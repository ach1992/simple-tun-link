package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/version"
)

// Compare runs using explicit workload fields and actual receiver/client
// windows. Configured endpoint metadata is not a measured WAN path identity.
type throughputComparisonContext struct {
	StartUTC         time.Time            `json:"start_utc"`
	EndUTC           time.Time            `json:"end_utc"`
	STLVersion       string               `json:"stl_version"`
	STLCommit        string               `json:"stl_commit"`
	IperfVersion     string               `json:"iperf3_version"`
	LocalAddress     string               `json:"local_address"`
	PeerAddress      string               `json:"peer_address"`
	UnderlayLocal    string               `json:"configured_underlay_local"`
	UnderlayPeer     string               `json:"configured_underlay_peer"`
	Encapsulation    domain.Encapsulation `json:"encapsulation"`
	CarrierTransport string               `json:"carrier_transport,omitempty"`
	SavedMTU         domain.MTUPolicy     `json:"saved_mtu"`
	SavedTXQueue     domain.TXQueuePolicy `json:"saved_tx_queue"`
}

func benchmarkContext(link domain.Link, iperf string, start, end time.Time) *throughputComparisonContext {
	c := &throughputComparisonContext{StartUTC: start.UTC(), EndUTC: end.UTC(), STLVersion: version.Version, STLCommit: version.Commit, IperfVersion: iperf,
		LocalAddress: link.Addresses.Local.String(), PeerAddress: link.Addresses.Peer.String(), UnderlayLocal: link.Underlay.Local.String(), UnderlayPeer: link.Underlay.Peer.String(),
		Encapsulation: link.Encapsulation, SavedMTU: link.MTU, SavedTXQueue: link.TXQueue}
	if link.Backend == domain.BackendMASQUE {
		c.CarrierTransport = link.MASQUE.TransportName()
	}
	return c
}

type linkThroughputResult struct {
	Attempt            *throughputAttempt           `json:"attempt,omitempty"`
	NativeEvidence     *nativeThroughputEvidence    `json:"native_evidence"`
	RequestedTCPBlock  *int                         `json:"requested_tcp_block_bytes,omitempty"`
	TCPBlockBytes      *int                         `json:"tcp_block_bytes,omitempty"`
	RequestedPayload   *int                         `json:"requested_udp_payload_bytes,omitempty"`
	Comparison         *throughputComparisonContext `json:"comparison_context,omitempty"`
	Load               *throughputLoadObservation   `json:"load_observation,omitempty"`
	SchemaVersion      int                          `json:"schema_version"`
	Operation          string                       `json:"operation"`
	LinkID             domain.LinkID                `json:"link_id"`
	Backend            domain.Backend               `json:"backend"`
	Protocol           string                       `json:"protocol"`
	Direction          string                       `json:"direction"`
	Seconds            int                          `json:"seconds"`
	Parallel           int                          `json:"parallel"`
	Port               int                          `json:"port"`
	BitratePerStream   *uint64                      `json:"requested_bitrate_bps_per_stream,omitempty"`
	PayloadBytes       *int                         `json:"udp_payload_bytes,omitempty"`
	SentBytes          uint64                       `json:"sent_bytes"`
	ReceivedBytes      uint64                       `json:"received_bytes"`
	SentMbps           float64                      `json:"sent_mbps"`
	ReceivedMbps       float64                      `json:"received_mbps"`
	SenderSeconds      float64                      `json:"sender_seconds"`
	ReceiverSeconds    float64                      `json:"receiver_seconds"`
	Retransmits        *uint64                      `json:"tcp_retransmits,omitempty"`
	UDPLostPackets     *int64                       `json:"udp_lost_packets,omitempty"`
	UDPReportedPackets *uint64                      `json:"udp_receiver_reported_packets,omitempty"`
	UDPLossPct         *float64                     `json:"udp_loss_pct,omitempty"`
	UDPJitterMs        *float64                     `json:"udp_jitter_ms,omitempty"`
}

type linkThroughputBatch struct {
	Attempt         *throughputAttempt     `json:"attempt,omitempty"`
	SchemaVersion   int                    `json:"schema_version"`
	Operation       string                 `json:"operation"`
	LinkID          domain.LinkID          `json:"link_id"`
	Backend         domain.Backend         `json:"backend"`
	Direction       string                 `json:"direction"`
	Status          string                 `json:"status"`
	Measurements    []linkThroughputResult `json:"measurements"`
	FailedDirection string                 `json:"failed_direction,omitempty"`
	Reason          string                 `json:"reason,omitempty"`
	Detail          string                 `json:"detail,omitempty"`
	NextStep        string                 `json:"next_step,omitempty"`
}

type iperfSummary struct {
	Socket      *int     `json:"socket"`
	Start       *float64 `json:"start"`
	End         *float64 `json:"end"`
	Sender      *bool    `json:"sender"`
	Bytes       *uint64  `json:"bytes"`
	Bitrate     *float64 `json:"bits_per_second"`
	Seconds     *float64 `json:"seconds"`
	Retransmits *uint64  `json:"retransmits"`
	Jitter      *float64 `json:"jitter_ms"`
	LostPackets *int64   `json:"lost_packets"`
	Packets     *uint64  `json:"packets"`
	Loss        *float64 `json:"lost_percent"`
}

func finiteNonnegative(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

var errNativeClientEndpointConflict = errors.New("native client endpoint contradicts selected Link")

// Return only the verified numerical projection, never raw peer metadata or
// tool errors. Sender/receiver are traffic endpoints, not necessarily the
// machine running this command.
func parseThroughputOutput(raw []byte, o throughputOptions, backend domain.Backend, direction string, local, peer netip.Addr) (linkThroughputResult, error) {
	if len(raw) == 0 || len(raw) > o.captureLimit() {
		return linkThroughputResult{}, fmt.Errorf("unverified throughput output length")
	}
	var r iperfReport
	if json.Unmarshal(raw, &r) != nil || r.Error != "" || r.End.Sent == nil || r.End.Received == nil || r.Start.Test == nil {
		return linkThroughputResult{}, fmt.Errorf("unverified iperf completion")
	}
	if r.conflictsWithClientEndpoints(local, peer, o.port) {
		return linkThroughputResult{}, errNativeClientEndpointConflict
	}
	t := r.Start.Test
	reverse := 0
	if direction == "peer_to_local" {
		reverse = 1
	}
	if t.Protocol != strings.ToUpper(o.protocol) || t.Streams != o.parallel || t.Duration != o.seconds ||
		t.Reverse == nil || *t.Reverse != reverse || (t.Bidir != nil && *t.Bidir != 0) ||
		(o.bitrate != nil && (t.Bitrate == nil || *t.Bitrate != float64(*o.bitrate))) ||
		(o.tcpBlock != 0 && t.Blksize != o.tcpBlock) ||
		(t.Bytes != nil && *t.Bytes != 0) || (t.Blocks != nil && *t.Blocks != 0) {
		return linkThroughputResult{}, fmt.Errorf("iperf measurement does not match requested test")
	}
	for _, item := range []*iperfSummary{r.End.Sent, r.End.Received} {
		if item.Bytes == nil || item.Bitrate == nil || item.Seconds == nil ||
			!finiteNonnegative(*item.Bitrate) || !finiteNonnegative(*item.Seconds) ||
			*item.Seconds <= 0 || *item.Seconds > float64(o.seconds)+throughputBenchmarkOverhead.Seconds() {
			return linkThroughputResult{}, fmt.Errorf("incomplete or invalid iperf metrics")
		}
	}
	out := linkThroughputResult{
		SchemaVersion: jsonSchemaVersion, Operation: "link_throughput", LinkID: o.id,
		Backend: backend, Protocol: o.protocol, Direction: direction, Seconds: o.seconds,
		Parallel: o.parallel, Port: o.port, BitratePerStream: o.bitrate,
		SentBytes: *r.End.Sent.Bytes, ReceivedBytes: *r.End.Received.Bytes,
		SentMbps: *r.End.Sent.Bitrate / 1e6, ReceivedMbps: *r.End.Received.Bitrate / 1e6,
		SenderSeconds: *r.End.Sent.Seconds, ReceiverSeconds: *r.End.Received.Seconds,
		NativeEvidence: projectNativeThroughput(r, "client", "stl_client_invocation"),
	}
	if o.protocol == "udp" {
		q := r.End.Received
		if t.Blksize < 16 || t.Blksize > 65507 || (o.payload != 0 && t.Blksize != o.payload) ||
			q.Jitter == nil || !finiteNonnegative(*q.Jitter) || q.LostPackets == nil ||
			q.Packets == nil || q.Loss == nil || math.IsNaN(*q.Loss) || math.IsInf(*q.Loss, 0) ||
			*q.Loss > 100 {
			return linkThroughputResult{}, fmt.Errorf("incomplete or invalid UDP receiver metrics")
		}
		// Some tool versions report signed loss after reordered packets.
		// Retain that observation rather than silently replacing it by zero.
		out.PayloadBytes = &t.Blksize
		if o.payload != 0 {
			out.RequestedPayload = &o.payload
		}
		out.UDPLostPackets, out.UDPReportedPackets, out.UDPLossPct, out.UDPJitterMs =
			q.LostPackets, q.Packets, q.Loss, q.Jitter
	} else {
		out.Retransmits = r.End.Sent.Retransmits
		if o.tcpBlock != 0 {
			out.RequestedTCPBlock = &o.tcpBlock
		}
		if t.Blksize > 0 {
			out.TCPBlockBytes = &t.Blksize
		}
	}
	return out, nil
}

func writeThroughputMeasurement(out io.Writer, m linkThroughputResult) {
	fmt.Fprintf(out, "Link %s: %ds %s, %d stream(s), %s.\n",
		m.LinkID, m.Seconds, strings.ToUpper(m.Protocol), m.Parallel, m.Direction)
	fmt.Fprintf(out, "Sender %.3f Mbit/s (%d bytes); receiver %.3f Mbit/s (%d bytes).\n",
		m.SentMbps, m.SentBytes, m.ReceivedMbps, m.ReceivedBytes)
	if m.Comparison != nil {
		c := m.Comparison
		menuSection(out, "Comparison context")
		menuField(out, "Run time (UTC)", c.StartUTC.Format(time.RFC3339)+" -> "+c.EndUTC.Format(time.RFC3339))
		menuField(out, "Local versions", "STL "+safeMenuText(c.STLVersion)+"; iperf3 "+c.IperfVersion)
		if c.STLCommit != "" {
			menuField(out, "STL commit", safeMenuText(c.STLCommit))
		}
		transport := string(m.Backend) + " / " + string(c.Encapsulation)
		if c.CarrierTransport != "" {
			transport += " / " + c.CarrierTransport
		}
		menuField(out, "Carrier", transport)
		if m.BitratePerStream != nil {
			menuField(out, "Requested per stream", fmt.Sprintf("%d bit/s", *m.BitratePerStream))
		}
		menuField(out, "Private endpoints", c.LocalAddress+" -> "+c.PeerAddress)
		menuField(out, "Configured underlay", c.UnderlayLocal+" -> "+c.UnderlayPeer)
		menuField(out, "Measured windows", fmt.Sprintf("Sender %.3f s / receiver %.3f s", m.SenderSeconds, m.ReceiverSeconds))
	}
	if m.Load != nil {
		menuSection(out, "Quality during benchmark")
		menuProse(out, m.Load.summary())
		if m.Load.Traffic != nil {
			writeInterfaceTraffic(out, *m.Load.Traffic)
		}
	}
	if m.Retransmits != nil {
		fmt.Fprintf(out, "TCP sender retransmits: %d.\n", *m.Retransmits)
	}
	if m.UDPLossPct != nil {
		fmt.Fprintf(out, "UDP payload: %d bytes; receiver loss %.3f%% (%d reported lost); jitter %.3f ms.\n",
			*m.PayloadBytes, *m.UDPLossPct, *m.UDPLostPackets, *m.UDPJitterMs)
	}
}
