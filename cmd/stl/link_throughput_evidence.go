package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"

	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

const throughputReportUsage = "stl link throughput-report --stdin --json"

// Native iperf3 fields shared by the numerical projection and the independent
// endpoint report. Never publish the raw document, errors or arbitrary strings.
type iperfReport struct {
	Error string `json:"error"`
	Start struct {
		Version       string          `json:"version"`
		Cookie        string          `json:"cookie"`
		Connected     []iperfSocket   `json:"connected"`
		Connecting    *iperfEndpoint  `json:"connecting_to"`
		Accepted      *iperfEndpoint  `json:"accepted_connection"`
		SocketBuffer  *uint64         `json:"sock_bufsize"`
		SendBuffer    *uint64         `json:"sndbuf_actual"`
		ReceiveBuffer *uint64         `json:"rcvbuf_actual"`
		Test          *iperfTestStart `json:"test_start"`
		TCPMSSDefault *int            `json:"tcp_mss_default"`
		TCPMSS        *int            `json:"tcp_mss"`
		Timestamp     *struct {
			Unix *int64 `json:"timesecs"`
		} `json:"timestamp"`
	} `json:"start"`
	End struct {
		Sent     *iperfSummary `json:"sum_sent"`
		Received *iperfSummary `json:"sum_received"`
		Streams  []struct {
			Sender   *iperfSummary `json:"sender"`
			Receiver *iperfSummary `json:"receiver"`
			UDP      *iperfSummary `json:"udp"`
		} `json:"streams"`
	} `json:"end"`
}

type iperfTestStart struct {
	Protocol string   `json:"protocol"`
	Streams  int      `json:"num_streams"`
	Duration int      `json:"duration"`
	Reverse  *int     `json:"reverse"`
	Bidir    *int     `json:"bidir"`
	Blksize  int      `json:"blksize"`
	Bitrate  *float64 `json:"target_bitrate"`
	FQRate   *float64 `json:"fqrate"`
	Omit     *int     `json:"omit"`
	Bytes    *uint64  `json:"bytes"`
	Blocks   *uint64  `json:"blocks"`
	TOS      *uint64  `json:"tos"`
	Interval *float64 `json:"interval"`
}

type iperfEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type iperfSocket struct {
	Socket     *int   `json:"socket"`
	LocalHost  string `json:"local_host"`
	LocalPort  int    `json:"local_port"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
}

// A cookie digest correlates native sessions; it is not authentication.
// Socket numbers identify streams only within this report, not across hosts.
type nativeThroughputEvidence struct {
	Version             int                       `json:"evidence_schema_version"`
	Status              string                    `json:"status"`
	Reason              string                    `json:"reason,omitempty"`
	Origin              string                    `json:"report_origin"`
	PeerCorrelation     string                    `json:"peer_correlation"`
	SessionCookieSHA256 string                    `json:"session_cookie_sha256,omitempty"`
	NativeVersion       string                    `json:"iperf3_version,omitempty"`
	EndpointRole        string                    `json:"endpoint_role,omitempty"`
	TrafficRole         string                    `json:"traffic_role,omitempty"`
	Workload            *nativeThroughputWorkload `json:"reported_workload,omitempty"`
	ControlPeer         *netip.AddrPort           `json:"observed_control_peer,omitempty"`
	LocalAggregate      *nativeThroughputMetric   `json:"local_aggregate,omitempty"`
	Streams             []nativeThroughputStream  `json:"streams,omitempty"`
	StreamMetricStatus  string                    `json:"stream_metric_status,omitempty"`
	LocalRoleVerified   bool                      `json:"local_role_verified"`
	NativeStartUnix     *int64                    `json:"native_start_unix,omitempty"`
}

type nativeThroughputWorkload struct {
	Protocol         string   `json:"protocol"`
	Parallel         int      `json:"parallel"`
	Seconds          int      `json:"seconds"`
	Reverse          bool     `json:"reverse"`
	BlockBytes       *int     `json:"block_bytes,omitempty"`
	TargetBitrate    *float64 `json:"target_bitrate_bps_per_stream,omitempty"`
	FQRate           *float64 `json:"fq_rate_bps,omitempty"`
	OmitSeconds      *int     `json:"omit_seconds,omitempty"`
	ReportInterval   *float64 `json:"report_interval_seconds,omitempty"`
	TOS              *uint64  `json:"tos,omitempty"`
	SocketBuffer     *uint64  `json:"socket_buffer_bytes,omitempty"`
	SendBuffer       *uint64  `json:"send_buffer_bytes,omitempty"`
	ReceiveBuffer    *uint64  `json:"receive_buffer_bytes,omitempty"`
	TargetBytes      *uint64  `json:"target_bytes,omitempty"`
	TargetBlocks     *uint64  `json:"target_blocks,omitempty"`
	Bidir            *int     `json:"bidir,omitempty"`
	TCPControlMSS    *int     `json:"tcp_control_mss_default,omitempty"`
	TCPConfiguredMSS *int     `json:"tcp_configured_mss,omitempty"`
}

type nativeThroughputMetric struct {
	Bytes              uint64   `json:"bytes"`
	Seconds            float64  `json:"seconds"`
	BitsPerSecond      float64  `json:"bits_per_second"`
	Start              *float64 `json:"start_seconds,omitempty"`
	End                *float64 `json:"end_seconds,omitempty"`
	Retransmits        *uint64  `json:"tcp_retransmits,omitempty"`
	Packets            *uint64  `json:"udp_packets,omitempty"`
	LostPackets        *int64   `json:"udp_lost_packets,omitempty"`
	LossPct            *float64 `json:"udp_loss_pct,omitempty"`
	JitterMs           *float64 `json:"udp_jitter_ms,omitempty"`
	LossInterpretation string   `json:"udp_loss_interpretation,omitempty"`
}

type nativeThroughputStream struct {
	Socket int                     `json:"local_socket"`
	Local  netip.AddrPort          `json:"observed_local"`
	Remote netip.AddrPort          `json:"observed_remote"`
	Metric *nativeThroughputMetric `json:"local_metric,omitempty"`
}

// An independently decodable address remains useful even when the other
// fields of its socket tuple are missing or invalid.
func nativeAddr(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" || a.Unmap().IsUnspecified() {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func validNativePort(port int) bool { return port > 0 && port <= 65535 }

func nativeAddrPort(host string, port int) (netip.AddrPort, bool) {
	a, ok := nativeAddr(host)
	if !ok || !validNativePort(port) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, uint16(port)), true
}

func nativeMetric(m *iperfSummary, seconds int, localSender bool, protocol string) *nativeThroughputMetric {
	if m == nil || m.Sender == nil || *m.Sender != localSender || m.Bytes == nil || m.Bitrate == nil || m.Seconds == nil ||
		!finiteNonnegative(*m.Bitrate) || !finiteNonnegative(*m.Seconds) || *m.Seconds <= 0 ||
		*m.Seconds > float64(seconds)+throughputBenchmarkOverhead.Seconds() {
		return nil
	}
	out := &nativeThroughputMetric{Bytes: *m.Bytes, Seconds: *m.Seconds, BitsPerSecond: *m.Bitrate}
	if m.Start != nil && m.End != nil && finiteNonnegative(*m.Start) && finiteNonnegative(*m.End) && *m.End >= *m.Start {
		out.Start, out.End = m.Start, m.End
	}
	if protocol == "TCP" && localSender {
		out.Retransmits = m.Retransmits
	}
	if protocol == "UDP" {
		out.Packets = m.Packets
		if !localSender {
			out.LostPackets = m.LostPackets
			if m.Loss != nil && !math.IsNaN(*m.Loss) && !math.IsInf(*m.Loss, 0) && *m.Loss <= 100 {
				out.LossPct = m.Loss
			}
			out.JitterMs = nativeOptionalRate(m.Jitter)
			if (out.LostPackets != nil && *out.LostPackets < 0) || (out.LossPct != nil && *out.LossPct < 0) {
				out.LossInterpretation = "native_signed_anomaly"
			}
		}
	}
	return out
}

func nativeOptionalRate(v *float64) *float64 {
	if v == nil || !finiteNonnegative(*v) {
		return nil
	}
	return v
}

// Complete means the report provides locally correlatable session/stream
// evidence. It never means that a peer report was obtained or authenticated.
func projectNativeThroughput(r iperfReport, expectedRole, origin string) *nativeThroughputEvidence {
	e := &nativeThroughputEvidence{Version: 1, Status: "unavailable", Origin: origin, PeerCorrelation: "not_performed"}
	unavailable := func(reason string) *nativeThroughputEvidence { e.Reason = reason; return e }
	// These native start facts do not depend on workload or completion.
	if len(r.Start.Cookie) == 36 {
		digest := sha256.Sum256([]byte(r.Start.Cookie))
		e.SessionCookieSHA256 = hex.EncodeToString(digest[:])
	}
	if m := iperf3TCPBindVersion.FindStringSubmatch(r.Start.Version); len(m) == 3 {
		e.NativeVersion = "3." + m[1]
		if m[2] != "" {
			e.NativeVersion += "." + m[2]
		}
	}
	if r.Start.Timestamp != nil && r.Start.Timestamp.Unix != nil && *r.Start.Timestamp.Unix > 0 {
		e.NativeStartUnix = r.Start.Timestamp.Unix
	}
	var control *iperfEndpoint
	if r.Start.Connecting != nil && r.Start.Accepted == nil {
		e.EndpointRole, control = "client", r.Start.Connecting
	} else if r.Start.Accepted != nil && r.Start.Connecting == nil {
		e.EndpointRole, control = "server", r.Start.Accepted
	}
	if control != nil {
		if ap, ok := nativeAddrPort(control.Host, control.Port); ok {
			e.ControlPeer = &ap
		}
	}
	// Preserve independently observed tuples even if test_start or final
	// metrics are absent. Never infer endpoints from requested addresses.
	type tuple struct{ Local, Remote netip.AddrPort }
	tuples := make(map[tuple]bool)
	sockets := make(map[int]bool)
	invalidStreams := false

	for _, c := range r.Start.Connected {
		local, lok := nativeAddrPort(c.LocalHost, c.LocalPort)
		remote, rok := nativeAddrPort(c.RemoteHost, c.RemotePort)
		key := tuple{local, remote}
		if !lok || !rok || c.Socket == nil || *c.Socket < 0 || sockets[*c.Socket] || tuples[key] {
			invalidStreams = true
			continue
		}
		sockets[*c.Socket], tuples[key] = true, true
		e.Streams = append(e.Streams, nativeThroughputStream{Socket: *c.Socket, Local: local, Remote: remote})
	}
	// The first row of a repeated socket/tuple is not privileged over
	// later rows. Do not publish an ambiguous inventory, even in legacy
	// numeric results. Client endpoint contradictions are checked on the
	// decoded report, independently of this normalization.
	if invalidStreams {
		e.Streams = nil
	}
	if r.Start.Test == nil {
		return unavailable("native_report_incomplete")
	}
	t := r.Start.Test
	if (t.Protocol != "TCP" && t.Protocol != "UDP") || t.Streams < 1 || t.Streams > maxThroughputStreams ||
		t.Duration < 1 || t.Duration > maxThroughputSeconds || t.Reverse == nil || (*t.Reverse != 0 && *t.Reverse != 1) {
		return unavailable("native_workload_unverified")
	}
	e.Status = "partial"
	e.Workload = &nativeThroughputWorkload{Protocol: strings.ToLower(t.Protocol), Parallel: t.Streams, Seconds: t.Duration,
		Reverse: *t.Reverse == 1, TargetBitrate: nativeOptionalRate(t.Bitrate), FQRate: nativeOptionalRate(t.FQRate),
		ReportInterval: nativeOptionalRate(t.Interval),
		SocketBuffer:   r.Start.SocketBuffer, SendBuffer: r.Start.SendBuffer, ReceiveBuffer: r.Start.ReceiveBuffer,
		TargetBytes: t.Bytes, TargetBlocks: t.Blocks}
	if t.Omit != nil && *t.Omit >= 0 {
		e.Workload.OmitSeconds = t.Omit
	}
	if t.TOS != nil && *t.TOS <= 255 {
		e.Workload.TOS = t.TOS
	}
	if t.Bidir != nil && (*t.Bidir == 0 || *t.Bidir == 1) {
		e.Workload.Bidir = t.Bidir
	}
	if t.Protocol == "TCP" {
		if r.Start.TCPMSSDefault != nil && *r.Start.TCPMSSDefault > 0 {
			e.Workload.TCPControlMSS = r.Start.TCPMSSDefault
		}
		if r.Start.TCPMSS != nil && *r.Start.TCPMSS > 0 {
			e.Workload.TCPConfiguredMSS = r.Start.TCPMSS
		}
	}
	if (t.Protocol == "TCP" && t.Blksize > 0 && t.Blksize <= maxTCPBlockBytes) ||
		(t.Protocol == "UDP" && t.Blksize >= 16 && t.Blksize <= 65507) {
		e.Workload.BlockBytes = &t.Blksize
	}
	if e.EndpointRole == "" {
		return unavailable("native_endpoint_role_unavailable")
	}
	if expectedRole != "" && e.EndpointRole != expectedRole {
		return unavailable("native_endpoint_role_mismatch")
	}
	// Unsupported or unknown native workload shapes are useful start
	// observations, but never establish a comparable local measurement.
	if t.Bidir == nil || *t.Bidir != 0 || (t.Omit != nil && *t.Omit != 0) ||
		(t.Bytes != nil && *t.Bytes != 0) || (t.Blocks != nil && *t.Blocks != 0) {
		return unavailable("native_workload_unverified")
	}
	localSender := (e.EndpointRole == "client") != e.Workload.Reverse
	e.TrafficRole = "receiver"
	localSummary := r.End.Received
	if localSender {
		e.TrafficRole = "sender"
		localSummary = r.End.Sent
	}
	// The selected TCP sum's flag describes the reporting endpoint's
	// local test role; UDP sums instead carry sender/receiver flags.
	// In both cases only the sum for the actual local role is eligible.
	// Do not infer a missing native flag or qualify a contradictory one.
	e.LocalAggregate = nativeMetric(localSummary, t.Duration, localSender, t.Protocol)
	e.LocalRoleVerified = e.LocalAggregate != nil
	if invalidStreams {
		return unavailable("native_stream_endpoints_unverified")
	}
	if len(e.Streams) != t.Streams {
		return unavailable("native_stream_endpoints_incomplete")
	}
	if e.ControlPeer != nil {
		for _, stream := range e.Streams {
			if stream.Remote.Addr() != e.ControlPeer.Addr() ||
				(e.EndpointRole == "client" && stream.Remote.Port() != e.ControlPeer.Port()) {
				return unavailable("native_stream_control_peer_mismatch")
			}
		}
	}
	if !e.LocalRoleVerified {
		return unavailable("native_local_metric_role_or_value_unverified")
	}
	if e.SessionCookieSHA256 == "" || e.ControlPeer == nil || e.NativeVersion == "" {
		return unavailable("native_session_or_local_metric_unavailable")
	}
	if e.Workload.BlockBytes == nil || e.Workload.TargetBitrate == nil {
		return unavailable("native_workload_fields_unavailable")
	}
	e.StreamMetricStatus = "unavailable"
	metrics := make(map[int]*nativeThroughputMetric, t.Streams)
	duplicates := make(map[int]bool)
	unexpectedMetric := false
	for _, s := range r.End.Streams {
		m := s.Receiver
		if localSender {
			m = s.Sender
		}
		if t.Protocol == "UDP" {
			m = s.UDP
		}
		if m == nil {
			continue
		}
		if m.Socket == nil || !sockets[*m.Socket] {
			unexpectedMetric = true
			continue
		}
		if _, exists := metrics[*m.Socket]; exists {
			duplicates[*m.Socket] = true
		}
		metrics[*m.Socket] = nativeMetric(m, t.Duration, localSender, t.Protocol)
	}
	count := 0
	for i := range e.Streams {
		stream := &e.Streams[i]
		if !duplicates[stream.Socket] {
			stream.Metric = metrics[stream.Socket]
		}
		if stream.Metric != nil {
			count++
		}
	}
	if count == len(e.Streams) && !unexpectedMetric {
		e.StreamMetricStatus = "complete"
	} else if count > 0 {
		e.StreamMetricStatus = "partial"
	}
	// Some native UDP receiver reports (including iperf3 3.18 server)
	// put sender-side or zero bytes in the per-stream objects even when
	// the local receiver aggregate is positive. Expose receiver stream
	// metrics only when all native roles, identities and byte totals agree.
	if t.Protocol == "UDP" && !localSender {
		total := uint64(0)
		valid := count == len(e.Streams) && !unexpectedMetric
		for _, stream := range e.Streams {
			if stream.Metric == nil || stream.Metric.Bytes > ^uint64(0)-total {
				valid = false
				break
			}
			total += stream.Metric.Bytes
		}
		if !valid || total != e.LocalAggregate.Bytes {
			e.StreamMetricStatus = "unverified_udp_receiver"
			for i := range e.Streams {
				e.Streams[i].Metric = nil
			}
		}
	}
	if r.Error != "" {
		return unavailable("native_report_incomplete")
	}
	e.Status = "complete"
	return e
}

// Check the decoded native report, not the normalized stream inventory.
// A valid address or remote port that contradicts the selected Link is
// positive evidence even when its socket identity or the rest of its tuple
// cannot be qualified. Unknown fields do not by themselves imply a mismatch.
// Both ordinary numeric results and failed-attempt receipts use this check.
func (r *iperfReport) conflictsWithClientEndpoints(local, peer netip.Addr, port int) bool {
	if r.Start.Accepted != nil && r.Start.Connecting == nil {
		return true
	}
	addressConflict := func(host string, expected netip.Addr) bool {
		observed, ok := nativeAddr(host)
		return ok && observed != expected.Unmap()
	}
	remoteConflict := func(host string, observedPort int) bool {
		return addressConflict(host, peer) || (validNativePort(observedPort) && observedPort != port)
	}
	if c := r.Start.Connecting; c != nil && remoteConflict(c.Host, c.Port) {
		return true
	}
	for _, s := range r.Start.Connected {
		if addressConflict(s.LocalHost, local) || remoteConflict(s.RemoteHost, s.RemotePort) {
			return true
		}
	}
	return false
}

// Project one independently captured native server report without starting
// traffic, accessing State, or asserting where/how the caller obtained it.
func throughputReportCommand(args []string, input io.Reader, out, errOut io.Writer) int {
	fail := func(code stlerr.Code, reason, summary string) int {
		e := stlerr.New(code, "link_throughput_report", "", "", summary)
		e.ReasonCode = reason
		e.NextStep = "Provide a complete native iperf3 one-off server JSON report captured locally with --interval 0; do not use a client peer summary."
		return readCommandPublicError(out, errOut, true, e)
	}
	if len(args) != 2 || args[0] != "--stdin" || args[1] != "--json" {
		return fail(stlerr.CodeInvalid, "invalid_request", "usage: "+throughputReportUsage)
	}
	limit := (throughputOptions{parallel: maxThroughputStreams}).captureLimit()
	raw, err := io.ReadAll(io.LimitReader(input, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return fail(stlerr.CodeInvalid, "native_report_unreadable", "cannot read compact native report")
	}
	defer clear(raw)
	var r iperfReport
	if json.Unmarshal(raw, &r) != nil || r.Error != "" || r.Start.Accepted == nil || r.Start.Connecting != nil {
		return fail(stlerr.CodeInvalid, "native_report_unverified", "not a completed native server report")
	}
	e := projectNativeThroughput(r, "server", "provided_native_server_report")
	report := struct {
		SchemaVersion int                       `json:"schema_version"`
		Operation     string                    `json:"operation"`
		Evidence      *nativeThroughputEvidence `json:"native_evidence"`
	}{jsonSchemaVersion, "link_throughput_report", e}
	if json.NewEncoder(out).Encode(report) != nil {
		fmt.Fprintln(errOut, "failed to encode native throughput report")
		return 1
	}
	if e.Status != "complete" {
		return 1
	}
	return 0
}
