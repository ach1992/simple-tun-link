package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/carrier/spoof"
	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestThroughputOptionsExplicitOperatorChoices(t *testing.T) {
	id := "lnk_1234567890abcdef1234567890abcdef"
	base := []string{"throughput", id, "--confirm", id}
	o, asJSON, issue := parseThroughputArgs(append(append([]string{}, base...),
		"--direction", "both", "--seconds", "120", "--port", "5202", "--parallel", "4",
		"--protocol", "udp", "--bitrate", "62500000", "--payload", "1200", "--json"))
	if issue != nil || !asJSON || o.id != domain.LinkID(id) || o.seconds != 120 || o.port != 5202 ||
		o.parallel != 4 || o.bitrate == nil || *o.bitrate != 62500000 || o.payload != 1200 ||
		!reflect.DeepEqual(o.directions(), []string{"local_to_peer", "peer_to_local"}) ||
		o.budget() != 2*throughputOperationBudget(120)-diagnoseOperationTimeout-throughputVersionBudget-throughputCompletionReserve {
		t.Fatalf("bad operator settings: %+v json=%v issue=%v budget=%v", o, asJSON, issue, o.budget())
	}
	got := strings.Join(o.clientArgs("10.0.0.1", "10.0.0.2", "stl-test", "peer_to_local"), " ")
	want := "--client 10.0.0.2 --bind 10.0.0.1 --bind-dev stl-test --port 5202 --time 120 --connect-timeout 2000 --interval 0 --json --parallel 4 --bitrate 62500000 --udp --udp-counters-64bit --length 1200 --reverse"
	if got != want {
		t.Fatalf("argv=%q want %q", got, want)
	}
	for _, flags := range [][]string{
		{"--seconds", "86401"}, {"--seconds", "0"}, {"--parallel", "129"},
		{"--parallel", "0"}, {"--direction", "automatic"}, {"--protocol", "sctp"},
		{"--protocol", "udp"}, {"--bitrate", "-1"}, {"--port", "0"}, {"--port", "65536"},
		{"--payload", "1200"}, {"--protocol", "udp", "--bitrate", "1", "--payload", "15"},
		{"--direction", "send", "--direction", "receive"}, {"--json", "--parallel", "1"},
		{"--client", "198.51.100.1"},
	} {
		if _, _, issue := parseThroughputArgs(append(append([]string{}, base...), flags...)); issue == nil {
			t.Fatalf("accepted invalid test %v", flags)
		}
	}
	for _, flags := range [][]string{
		{"--seconds", "86400", "--parallel", "128"},
		{"--protocol", "udp", "--bitrate", "0", "--payload", "65507"},
	} {
		if _, _, issue := parseThroughputArgs(append(append([]string{}, base...), flags...)); issue != nil {
			t.Fatalf("rejected supported tool limit %v", flags)
		}
	}
}

func TestThroughputSequentialDirectionsRetainFirstVerifiedObservation(t *testing.T) {
	for _, scenario := range []string{"complete", "peer_failure", "route_drift"} {
		t.Run(scenario, func(t *testing.T) {
			_, link, opts, tool, route := fixtureThroughput(t)
			id := string(link.ID)
			tool.onCall = func() {
				if tool.calls == 1 {
					if strings.Contains(strings.Join(tool.args, " "), "--reverse") {
						t.Fatal("first direction must send")
					}
					if scenario == "route_drift" {
						route.badRoute = true
					}
					return
				}
				if !strings.Contains(strings.Join(tool.args, " "), "--reverse") {
					t.Fatal("second direction must receive")
				}
				if scenario == "peer_failure" {
					tool.errorText = "private remote failure"
				}
				tool.output = strings.Replace(goodIperfJSON, `"reverse":0`, `"reverse":1`, 1)
			}
			code, stdout, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--direction", "both", "--json"}, opts)
			var batch linkThroughputBatch
			if err := json.Unmarshal([]byte(stdout), &batch); err != nil {
				t.Fatalf("%s: %v stdout=%s stderr=%s", scenario, err, stdout, stderr)
			}
			if batch.Direction != "both_sequential" || len(batch.Measurements) == 0 ||
				batch.Measurements[0].Direction != "local_to_peer" || batch.Measurements[0].ReceivedMbps != 9.9 ||
				strings.Contains(stdout+stderr, "private remote failure") {
				t.Fatalf("invalid batch: code=%d %+v", code, batch)
			}
			switch scenario {
			case "complete":
				if code != 0 || tool.calls != 2 || batch.Status != "complete" || len(batch.Measurements) != 2 ||
					batch.Measurements[1].Direction != "peer_to_local" {
					t.Fatalf("not complete: %d calls=%d %+v", code, tool.calls, batch)
				}
			case "peer_failure":
				if code == 0 || tool.calls != 2 || batch.Status != "partial" || len(batch.Measurements) != 1 ||
					batch.FailedDirection != "peer_to_local" || batch.Reason != "throughput_native_failed" {
					t.Fatalf("missing partial failure: %d %+v", code, batch)
				}
			case "route_drift":
				if code == 0 || tool.calls != 1 || batch.Status != "partial" || len(batch.Measurements) != 1 ||
					batch.Reason != "throughput_route_unverified" {
					t.Fatalf("route drift continued: %d calls=%d %+v", code, tool.calls, batch)
				}
			}
		})
	}
}

const goodUDPMeasurement = `{"start":{"test_start":{"protocol":"UDP","num_streams":2,"duration":3,"reverse":1,"blksize":1200,"target_bitrate":5000000}},
"end":{"sum":{"bytes":1200000,"lost_percent":0,"jitter_ms":0},
"sum_sent":{"seconds":3.01,"bytes":3000000,"bits_per_second":8000000,"packets":2500},
"sum_received":{"seconds":3,"bytes":600000,"bits_per_second":1600000,"packets":500,"lost_packets":2000,"lost_percent":80,"jitter_ms":3.125}}}`

func TestThroughputUDPUsesReceiverNotAmbiguousSumAndValidatesRequest(t *testing.T) {
	_, link, opts, tool, _ := fixtureThroughput(t)
	id := string(link.ID)
	tool.output = goodUDPMeasurement
	code, stdout, stderr := callThroughput([]string{"link", "throughput", id, "--confirm", id, "--direction", "receive",
		"--protocol", "udp", "--parallel", "2", "--bitrate", "5000000", "--payload", "1200", "--json"}, opts)
	var m linkThroughputResult
	if err := json.Unmarshal([]byte(stdout), &m); err != nil || code != 0 || stderr != "" ||
		m.Protocol != "udp" || m.Direction != "peer_to_local" || m.ReceivedMbps != 1.6 ||
		m.UDPLossPct == nil || *m.UDPLossPct != 80 || m.UDPLostPackets == nil || *m.UDPLostPackets != 2000 ||
		m.UDPJitterMs == nil || *m.UDPJitterMs != 3.125 || m.PayloadBytes == nil || *m.PayloadBytes != 1200 ||
		m.Retransmits != nil || tool.calls != 1 || !strings.Contains(strings.Join(tool.args, " "), "--udp --udp-counters-64bit --length 1200 --reverse") {
		t.Fatalf("wrong UDP receiver metrics: code=%d out=%s err=%s parse=%v", code, stdout, stderr, err)
	}
	o, _, _ := parseThroughputArgs([]string{"throughput", id, "--confirm", id, "--protocol", "udp", "--direction", "receive", "--parallel", "2", "--bitrate", "5000000", "--payload", "1200"})
	for _, raw := range []string{
		strings.Replace(goodUDPMeasurement, `"reverse":1`, `"reverse":0`, 1),
		strings.Replace(goodUDPMeasurement, `"num_streams":2`, `"num_streams":1`, 1),
		strings.Replace(goodUDPMeasurement, `"blksize":1200`, `"blksize":1201`, 1),
		strings.Replace(goodUDPMeasurement, `"target_bitrate":5000000`, `"target_bitrate":5000001`, 1),
		strings.Replace(goodUDPMeasurement, `"jitter_ms":3.125`, `"jitter_ms":null`, 1),
		strings.Replace(goodUDPMeasurement, `"lost_percent":80`, `"lost_percent":101`, 1),
	} {
		if _, err := parseThroughputOutput([]byte(raw), o, link.Backend, "peer_to_local", link.Addresses.Local.Addr(), link.Addresses.Peer.Addr()); err == nil {
			t.Fatalf("accepted unverified output: %s", raw)
		}
	}
}

func TestThroughputNewNativeAndManagedInterfaces(t *testing.T) {
	id := domain.LinkID("lnk_1234567890abcdef1234567890abcdef")
	name, err := spoof.TunnelName(id)
	if err != nil {
		t.Fatal(err)
	}
	if got := throughputMeasuredInterface(linkDiagnostic{report: diagnostics.Report{LinkID: id}}, domain.BackendSpoof); got != name {
		t.Fatalf("expected verified Spoof name %s, got %s", name, got)
	}
	r := diagnostics.L2TPv3Report{}
	r.State.Interface = "stl-l2tp"
	if got := throughputMeasuredInterface(linkDiagnostic{report: r}, domain.BackendL2TPv3); got != r.State.Interface {
		t.Fatalf("L2TP interface lost: %s", got)
	}
}
