package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/diagnostics"
	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
)

// Attempt evidence describes one invocation/direction, not proof of payload
// delivery. Unknown is explicit: a started process may fail before traffic,
// and an abruptly killed wrapper cannot publish a cleanup receipt.
type throughputRequestedWorkload struct {
	Protocol   string  `json:"protocol"`
	Direction  string  `json:"direction"`
	Seconds    int     `json:"seconds"`
	Parallel   int     `json:"parallel"`
	Port       int     `json:"port"`
	Bitrate    *uint64 `json:"bitrate_bps_per_stream,omitempty"`
	TCPBlock   *int    `json:"tcp_block_bytes,omitempty"`
	UDPPayload *int    `json:"udp_payload_bytes,omitempty"`
}
type throughputAttempt struct {
	RequestedWorkload     *throughputRequestedWorkload `json:"requested_workload,omitempty"`
	ClientInvocationStart *time.Time                   `json:"client_invocation_start_utc,omitempty"`
	ClientInvocationEnd   *time.Time                   `json:"client_invocation_end_utc,omitempty"`

	Version               int                       `json:"attempt_schema_version"`
	Stage                 string                    `json:"stage"`
	Outcome               string                    `json:"outcome"`
	Preflight             string                    `json:"active_preflight"`
	PayloadClient         string                    `json:"payload_client"`
	ChildCleanup          string                    `json:"owned_child_cleanup"`
	Direction             string                    `json:"direction,omitempty"`
	ExpectedRevision      string                    `json:"expected_link_revision,omitempty"`
	ExpectedIfIndex       int                       `json:"expected_ifindex,omitempty"`
	AdmittedRevision      string                    `json:"admitted_link_revision,omitempty"`
	Attachment            *throughputAttachment     `json:"attachment,omitempty"`
	PartialNativeEvidence *nativeThroughputEvidence `json:"partial_native_evidence,omitempty"`
}

type throughputAttachment struct {
	Interface    string                             `json:"admitted_interface"`
	LocalAddress string                             `json:"admitted_local_address"`
	PeerAddress  string                             `json:"admitted_peer_address"`
	Selected     *diagnostics.PrivateLinkAttachment `json:"selected,omitempty"`
	Before       *diagnostics.PrivateLinkAttachment `json:"before_client,omitempty"`
	After        *diagnostics.PrivateLinkAttachment `json:"after_client,omitempty"`
	Status       string                             `json:"status"`
}

func newThroughputAttempt(o throughputOptions) throughputAttempt {
	requested := &throughputRequestedWorkload{Protocol: o.protocol, Direction: o.direction, Seconds: o.seconds, Parallel: o.parallel, Port: o.port, Bitrate: o.bitrate}
	if o.tcpBlock != 0 {
		requested.TCPBlock = &o.tcpBlock
	}
	if o.payload != 0 {
		requested.UDPPayload = &o.payload
	}
	return throughputAttempt{Version: 1, RequestedWorkload: requested, Stage: "arguments", Outcome: "failed",
		Preflight: "not_attempted", PayloadClient: "not_started", ChildCleanup: "not_applicable",
		ExpectedRevision: o.expectedRevision, ExpectedIfIndex: o.expectedIfIndex}
}

func (a *throughputAttempt) execution(e *linux.ProcessExecution) {
	a.PayloadClient, a.ChildCleanup = "unknown", "unknown"
	if e == nil {
		return
	}
	if !e.Started {
		a.PayloadClient, a.ChildCleanup = "not_started", "not_applicable"
		return
	}
	a.PayloadClient = "started"
	if e.Reaped {
		a.ChildCleanup = "reaped"
	}
}

func (a *throughputAttempt) failure(err error) {
	a.Outcome = "failed"
	if errors.Is(err, context.DeadlineExceeded) {
		a.Outcome = "expired"
	} else if errors.Is(err, context.Canceled) {
		a.Outcome = "canceled"
	}
}

func writeThroughputAttemptError(out, errOut io.Writer, asJSON bool, e *stlerr.Error, a throughputAttempt) int {
	if !asJSON {
		return readCommandPublicError(out, errOut, false, e)
	}
	e = stlerr.WithGuidance(e)
	payload := struct {
		linkReadErrorResponse
		Attempt throughputAttempt `json:"attempt"`
	}{linkReadErrorResponse{SchemaVersion: jsonSchemaVersion, Error: e}, a}
	if json.NewEncoder(out).Encode(payload) != nil {
		fmt.Fprintln(errOut, "failed to encode throughput attempt")
		return 1
	}
	switch e.Code {
	case stlerr.CodeInvalid:
		return 2
	case stlerr.CodeUnsupported:
		return 4
	default:
		return 1
	}
}

// Native error text is untrusted. Recognize only a known connect category,
// never copy the report's error, hostname, credentials or stderr.
func throughputNativeFailure(raw []byte) string {
	var r struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &r) == nil &&
		(strings.HasPrefix(r.Error, "unable to connect to server - ") || strings.HasPrefix(r.Error, "unable to connect to server:")) {
		return "throughput_server_unavailable"
	}
	return "throughput_native_failed"
}

func partialThroughputNativeEvidence(raw []byte, o throughputOptions, local, peer netip.Addr) *nativeThroughputEvidence {
	if len(raw) == 0 || len(raw) > o.captureLimit() {
		return nil
	}
	var r iperfReport
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	e := projectNativeThroughput(r, "client", "stl_client_invocation")
	// A failed attempt cannot qualify as a completed sample, even if
	// the native document contains complete-looking aggregates.
	if !e.matchesClientEndpoints(local, peer, o.port) || e.EndpointRole != "client" {
		e.Reason = "native_client_endpoint_unverified"
		// Do not export foreign endpoints or attribute their metrics to
		// the selected Link. Session/workload/time remain native facts.
		e.ControlPeer, e.Streams, e.LocalAggregate = nil, nil, nil
		e.LocalRoleVerified, e.StreamMetricStatus = false, ""
	} else if e.streamInventoryInvalid {
		// A repeated socket or tuple is ambiguous, including the first
		// occurrence. Retain independent aggregate and start metadata.
		e.Streams, e.StreamMetricStatus = nil, ""
	}
	if e.Reason == "" {
		e.Reason = "native_attempt_not_verified"
	}
	if e.SessionCookieSHA256 != "" || e.NativeVersion != "" || e.NativeStartUnix != nil ||
		e.Workload != nil || e.ControlPeer != nil || len(e.Streams) != 0 || e.LocalAggregate != nil {
		e.Status = "partial"
	} else {
		e.Status = "unavailable"
	}
	return e
}
