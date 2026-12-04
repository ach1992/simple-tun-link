package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// Minimal native-shaped reports, not simulated network acceptance.
const evidenceFixtureCookie = "abcdefghijklmnopqrstuvwxyz0123456789"

func nativeEvidenceFixture(server bool, reverse bool, protocol string) iperfReport {
	var r iperfReport
	local, remote, localPort, remotePort := "10.70.0.1", "10.70.0.2", 49151, 5201
	controlKey, controlPort := "connecting_to", 5201
	socket := 5
	if server {
		local, remote, localPort, remotePort = remote, local, remotePort, localPort
		controlKey, controlPort, socket = "accepted_connection", 49152, 9
	}
	rev := 0
	if reverse {
		rev = 1
	}
	raw := fmt.Sprintf(`{"start":{"version":"iperf 3.18","system_info":"HOST_PRIVATE_TEXT","cookie":%q,
		%q:{"host":%q,"port":%d},
		"connected":[{"socket":%d,"local_host":%q,"local_port":%d,"remote_host":%q,"remote_port":%d}],
		"test_start":{"protocol":%q,"num_streams":1,"duration":3,"reverse":%d,"bidir":0,"blksize":1200,"target_bitrate":5000000,"fqrate":0,"omit":0,"interval":0}},
		"end":{"sum_sent":{"bytes":375000,"seconds":3,"bits_per_second":1000000},
		"sum_received":{"bytes":360000,"seconds":3.1,"bits_per_second":929032.258},
		"streams":[{"sender":{"socket":%d,"bytes":375000,"seconds":3,"bits_per_second":1000000},
		"receiver":{"socket":%d,"bytes":360000,"seconds":3.1,"bits_per_second":929032.258}}]}}`,
		evidenceFixtureCookie, controlKey, remote, controlPort, socket, local, localPort, remote, remotePort, protocol, rev, socket, socket)
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		panic(err)
	}
	localSender := (!server) != reverse
	sender, receiver := true, false
	if protocol == "TCP" {
		sender, receiver = localSender, localSender
	}
	r.End.Sent.Sender, r.End.Received.Sender = &sender, &receiver
	r.End.Streams[0].Sender.Sender, r.End.Streams[0].Receiver.Sender = &sender, &receiver
	return r
}

// Consumer-side correlation uses actual native cookie and reciprocal endpoint
// pairs, not local socket numbers or client-side peer summaries. Kept here as
// acceptance evidence for the documented external contract, not a new engine.
func nativeEvidencePairCorrelates(client, server *nativeThroughputEvidence) bool {
	if client == nil || server == nil || client.Status != "complete" || server.Status != "complete" ||
		client.Version != 1 || server.Version != 1 ||
		client.Origin != "stl_client_invocation" || server.Origin != "provided_native_server_report" ||
		client.EndpointRole != "client" || server.EndpointRole != "server" ||
		client.TrafficRole == server.TrafficRole || client.SessionCookieSHA256 == "" ||
		client.SessionCookieSHA256 != server.SessionCookieSHA256 || client.Workload == nil || server.Workload == nil ||
		client.LocalAggregate == nil || server.LocalAggregate == nil ||
		!client.LocalRoleVerified || !server.LocalRoleVerified {
		return false
	}
	c, s := client.Workload, server.Workload
	if c.Protocol != s.Protocol || c.Reverse != s.Reverse || c.Seconds != s.Seconds || c.Parallel != s.Parallel ||
		c.BlockBytes == nil || c.TargetBitrate == nil ||
		!reflect.DeepEqual(c.BlockBytes, s.BlockBytes) || !reflect.DeepEqual(c.TargetBitrate, s.TargetBitrate) ||
		!reflect.DeepEqual(c.FQRate, s.FQRate) || !reflect.DeepEqual(c.OmitSeconds, s.OmitSeconds) ||
		!reflect.DeepEqual(c.ReportInterval, s.ReportInterval) || !reflect.DeepEqual(c.TOS, s.TOS) ||
		len(client.Streams) != c.Parallel || len(server.Streams) != s.Parallel {
		return false
	}
	matched := make(map[netip.AddrPort]map[netip.AddrPort]bool)
	for _, stream := range server.Streams {
		if matched[stream.Remote] == nil {
			matched[stream.Remote] = make(map[netip.AddrPort]bool)
		}
		matched[stream.Remote][stream.Local] = true
	}
	for _, stream := range client.Streams {
		if !matched[stream.Local][stream.Remote] {
			return false
		}
		delete(matched[stream.Local], stream.Remote)
	}
	return true
}

func TestNativeThroughputEndpointEvidence(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			cr := nativeEvidenceFixture(false, reverse, "TCP")
			sr := nativeEvidenceFixture(true, reverse, "TCP")
			c := projectNativeThroughput(cr, "client", "stl_client_invocation")
			s := projectNativeThroughput(sr, "server", "provided_native_server_report")
			if !nativeEvidencePairCorrelates(c, s) || c.Streams[0].Socket == s.Streams[0].Socket ||
				c.PeerCorrelation != "not_performed" || s.PeerCorrelation != "not_performed" ||
				c.StreamMetricStatus != "complete" || s.StreamMetricStatus != "complete" ||
				cr.conflictsWithClientEndpoints(netip.MustParseAddr("10.70.0.1"), netip.MustParseAddr("10.70.0.2"), 5201) {
				t.Fatalf("uncorrelatable evidence: %+v %+v", c, s)
			}
			receiver := s
			if reverse {
				receiver = c
			}
			if receiver.TrafficRole != "receiver" || receiver.LocalAggregate.Bytes != 360000 || receiver.LocalAggregate.Seconds != 3.1 ||
				receiver.Streams[0].Metric.Bytes != 360000 {
				t.Fatal("local receiver evidence taken from wrong role")
			}
			if nativeEvidencePairCorrelates(c, nil) {
				t.Fatal("qualified missing peer")
			}
			for _, mutation := range []func(*iperfReport){
				func(r *iperfReport) { r.Start.Cookie = "123456789012345678901234567890123456" },
				func(r *iperfReport) { r.Start.Connected[0].RemotePort++ },
				func(r *iperfReport) { r.Start.Test.Duration++ },
				func(r *iperfReport) { r.Start.Connected = nil },
				func(r *iperfReport) { r.Start.Cookie = "" },
				func(r *iperfReport) { r.Start.Test.Bitrate = nil },
			} {
				bad := nativeEvidenceFixture(true, reverse, "TCP")
				mutation(&bad)
				if nativeEvidencePairCorrelates(c, projectNativeThroughput(bad, "server", "provided_native_server_report")) {
					t.Fatal("qualified different or incomplete native report")
				}
			}
		})
	}
}

func TestNativeThroughputMissingOrConflictingClientEvidence(t *testing.T) {
	_, link, opts, tool, _ := fixtureThroughput(t)
	id := string(link.ID)
	raw := nativeEvidenceFixture(false, false, "TCP")
	raw.Start.Connecting.Host = link.Addresses.Peer.Addr().String()
	raw.Start.Connected[0].LocalHost = link.Addresses.Local.Addr().String()
	raw.Start.Connected[0].RemoteHost = "192.0.2.44"
	// A missing cookie must not suppress a known contradictory endpoint.
	raw.Start.Cookie = ""
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	tool.output = string(b)
	code, output, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--json"}, opts)
	if code == 0 || !strings.Contains(output, "throughput_result_unverified") || strings.Contains(output+stderr, "192.0.2.44") {
		t.Fatalf("contradictory native endpoint was not rejected: %d %s %s", code, output, stderr)
	}
	o := throughputOptions{id: link.ID, seconds: 3, parallel: 1, port: 5201, protocol: "tcp"}
	legacy, err := parseThroughputOutput([]byte(goodIperfJSON), o, domain.BackendGRE, "local_to_peer", link.Addresses.Local.Addr(), link.Addresses.Peer.Addr())
	if err != nil || legacy.NativeEvidence == nil || legacy.NativeEvidence.Status == "complete" ||
		legacy.NativeEvidence.PeerCorrelation != "not_performed" || legacy.ReceivedBytes != 3712500 {
		t.Fatal("missing native evidence changed legacy aggregate or was qualified", err)
	}
}

func TestNativeServerReportProjectionAndRedaction(t *testing.T) {
	r := nativeEvidenceFixture(true, false, "TCP")
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	// These native fields are deliberately not projected.
	raw = append(raw[:len(raw)-1], []byte(`,"system_info":"SECRET_NATIVE_TEXT","server_output_text":"RAW_PRIVATE_OUTPUT"}`)...)
	var out, errOut strings.Builder
	code := runWithRuntimeInput([]string{"link", "throughput-report", "--stdin", "--json"}, strings.NewReader(string(raw)), &out, &errOut, nil)
	var got struct {
		SchemaVersion int                       `json:"schema_version"`
		Operation     string                    `json:"operation"`
		Evidence      *nativeThroughputEvidence `json:"native_evidence"`
	}
	if err := json.Unmarshal([]byte(out.String()), &got); err != nil || code != 0 || errOut.Len() != 0 ||
		got.SchemaVersion != 1 || got.Operation != "link_throughput_report" || got.Evidence == nil ||
		got.Evidence.TrafficRole != "receiver" || got.Evidence.Status != "complete" ||
		strings.Contains(out.String(), evidenceFixtureCookie) || strings.Contains(out.String(), "SECRET_NATIVE_TEXT") ||
		strings.Contains(out.String(), "RAW_PRIVATE_OUTPUT") {
		t.Fatalf("invalid or unsafe report: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	for _, bad := range []string{
		`{"error":"RAW_SECRET_ERROR"}`,
		`{"start":{"connecting_to":{"host":"10.70.0.2","port":5201}},"end":{"sum_received":{"bytes":9999}}}`,
	} {
		out.Reset()
		errOut.Reset()
		if runWithRuntimeInput([]string{"link", "throughput-report", "--stdin", "--json"}, strings.NewReader(bad), &out, &errOut, nil) == 0 ||
			strings.Contains(out.String()+errOut.String(), "RAW_SECRET_ERROR") || strings.Contains(out.String(), `"status":"complete"`) {
			t.Fatal("incomplete or client summary qualified as server evidence")
		}
	}
}

func TestNativeUDPReceiverPerStreamCoherence(t *testing.T) {
	r := nativeEvidenceFixture(true, false, "UDP")
	r.End.Streams[0].UDP = r.End.Streams[0].Receiver
	sender := false
	r.End.Streams[0].UDP.Sender = &sender
	e := projectNativeThroughput(r, "server", "provided_native_server_report")
	if e.Status != "complete" || e.StreamMetricStatus != "complete" || e.Streams[0].Metric == nil {
		t.Fatal("coherent native receiver stream missing")
	}
	zero := uint64(0)
	r.End.Streams[0].UDP.Bytes = &zero
	e = projectNativeThroughput(r, "server", "provided_native_server_report")
	if e.Status != "complete" || e.LocalAggregate.Bytes != 360000 || e.StreamMetricStatus != "unverified_udp_receiver" || e.Streams[0].Metric != nil {
		t.Fatal("inconsistent native UDP receiver stream became measured zero")
	}
}

func TestNativeThroughputRoleProvenance(t *testing.T) {
	for _, protocol := range []string{"TCP", "UDP"} {
		for _, server := range []bool{false, true} {
			for _, reverse := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/server=%t/reverse=%t", protocol, server, reverse), func(t *testing.T) {
					r := nativeEvidenceFixture(server, reverse, protocol)
					localSender := (!server) != reverse
					m := r.End.Received
					if localSender {
						m = r.End.Sent
					}
					for _, marker := range []*bool{nil, new(bool)} {
						if marker != nil {
							*marker = !localSender
						}
						m.Sender = marker
						e := projectNativeThroughput(r, "", "test")
						if e.Status == "complete" || e.LocalRoleVerified || e.LocalAggregate != nil {
							t.Fatal("qualified a missing or contradictory aggregate role")
						}
					}
					m.Sender = &localSender
					e := projectNativeThroughput(r, "", "test")
					if e.Status != "complete" || !e.LocalRoleVerified {
						t.Fatal("failed to qualify valid local role")
					}
				})
			}
		}
	}
}

func TestNativeReceiverMetricsAndStreamRole(t *testing.T) {
	r := nativeEvidenceFixture(true, false, "UDP")
	packets, lost, loss, jitter := uint64(300), int64(-1), -0.33, 0.14
	r.End.Received.Packets, r.End.Received.LostPackets, r.End.Received.Loss, r.End.Received.Jitter = &packets, &lost, &loss, &jitter
	r.End.Streams[0].UDP = r.End.Streams[0].Receiver
	e := projectNativeThroughput(r, "server", "test")
	m := e.LocalAggregate
	if e.Status != "complete" || m == nil || m.Packets == nil || *m.Packets != packets ||
		m.LostPackets == nil || *m.LostPackets != lost || m.LossPct == nil || *m.LossPct != loss ||
		m.JitterMs == nil || *m.JitterMs != jitter || m.LossInterpretation != "native_signed_anomaly" {
		t.Fatal("independent receiver metrics were not preserved")
	}
	sender := true
	r.End.Streams[0].UDP.Sender = &sender
	e = projectNativeThroughput(r, "server", "test")
	if e.Streams[0].Metric != nil || e.StreamMetricStatus != "unverified_udp_receiver" {
		t.Fatal("qualified a contradictory stream")
	}
	r = nativeEvidenceFixture(true, true, "TCP")
	retransmits := uint64(7)
	r.End.Sent.Retransmits = &retransmits
	e = projectNativeThroughput(r, "server", "test")
	if e.LocalAggregate == nil || e.LocalAggregate.Retransmits == nil || *e.LocalAggregate.Retransmits != retransmits {
		t.Fatal("missing native sender retransmits")
	}
	r.End.Streams[0].Sender.Sender = nil
	e = projectNativeThroughput(r, "server", "test")
	if e.Streams[0].Metric != nil || e.StreamMetricStatus == "complete" {
		t.Fatal("qualified TCP stream without role marker")
	}
}

// Control-peer fields are independent observations too. Invalid or absent
// fields must neither conceal a valid contradiction nor invent one.
func TestNativeClientControlEndpointPartialFields(t *testing.T) {
	local, peer := netip.MustParseAddr("10.70.0.1"), netip.MustParseAddr("10.70.0.2")
	for _, tc := range []struct {
		name, host string
		port       int
		conflict   bool
	}{
		{"matching_mapped", "::ffff:10.70.0.2", 5201, false},
		{"missing_port", "10.70.0.2", 0, false},
		{"missing_address", "", 5201, false},
		{"malformed_address", "invalid", 5201, false},
		{"unspecified_address", "0.0.0.0", 5201, false},
		{"invalid_port", "10.70.0.2", 65536, false},
		{"address_conflict_without_port", "192.0.2.44", 0, true},
		{"address_conflict_with_invalid_port", "192.0.2.44", 65536, true},
		{"port_conflict_without_address", "", 5202, true},
		{"port_conflict_with_invalid_address", "invalid", 5202, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := nativeEvidenceFixture(false, false, "TCP")
			r.Start.Connecting = &iperfEndpoint{Host: tc.host, Port: tc.port}
			if r.conflictsWithClientEndpoints(local, peer, 5201) != tc.conflict {
				t.Fatal("independently decoded control peer evidence misclassified")
			}
		})
	}
}
