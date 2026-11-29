package masquehost

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
)

func TestSessionJournalOnlyAttributedClassifiedEvents(t *testing.T) {
	link, _ := generateTestLinks(t)
	unit := unitName(link.ID)
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	inv := strings.Repeat("a", 32)
	e := masque.SessionEvent{SchemaVersion: 1, LinkID: link.ID, Transport: "h2", Role: "listen", Attempt: 2, Event: "session_established"}
	message, _ := json.Marshal(e)
	row := map[string]string{"_SYSTEMD_UNIT": unit, "_SYSTEMD_INVOCATION_ID": inv,
		"_BOOT_ID": strings.ReplaceAll(boot, "-", ""), "_TRANSPORT": "stdout", "_PID": "321",
		"__REALTIME_TIMESTAMP": "1760000000000000", "MESSAGE": string(message)}
	encode := func() []byte {
		b, _ := json.Marshal(row)
		return append(b, '\n')
	}
	got, err := parseSessionJournal(encode(), link, unit, inv, boot, 321)
	if err != nil || len(got) != 1 || got[0].SessionEvent != e {
		t.Fatalf("valid event lost: %v %v", got, err)
	}
	for _, key := range []string{"_SYSTEMD_UNIT", "_SYSTEMD_INVOCATION_ID", "_BOOT_ID", "_TRANSPORT", "_PID", "__REALTIME_TIMESTAMP"} {
		old := row[key]
		row[key] = "incorrect"
		if _, err := parseSessionJournal(encode(), link, unit, inv, boot, 321); err == nil {
			t.Fatalf("accepted foreign %s", key)
		}
		row[key] = old
	}
	for _, msg := range []string{"arbitrary sensitive payload", string(message) + " {}",
		strings.Replace(string(message), "h2", "h3", 1),
		strings.TrimSuffix(string(message), "}") + `,"secret":"never_return"}`} {
		row["MESSAGE"] = msg
		got, err := parseSessionJournal(encode(), link, unit, inv, boot, 321)
		if err != nil || len(got) != 0 {
			t.Fatalf("unclassified event escaped: %v %v", got, err)
		}
	}
	if _, err := parseSessionJournal([]byte("{}"), link, unit, inv, boot, 321); err == nil {
		t.Fatal("accepted incomplete journal")
	}
}

func TestAbsentSessionUnitDoesNotInventNumericObservations(t *testing.T) {
	report := masquebackend.SessionDiagnostics{UnitLoaded: false, JournalState: "no_current_invocation"}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"restart_count", "exit_status"} {
		if value, ok := got[key]; !ok || value != nil {
			t.Errorf("unavailable %s presented as %v", key, value)
		}
	}
}

func TestSessionNumericPropertyAvailability(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		loaded                bool
		props                 map[string]string
		wantRestart, wantExit *uint64
	}{
		{"zero", true, map[string]string{"NRestarts": "0", "ExecMainStatus": "0"}, new(uint64), new(uint64)},
		{"nonzero", true, map[string]string{"NRestarts": "3", "ExecMainStatus": "17"}, ptrSessionUint(3), ptrSessionUint(17)},
		{"missing restart", true, map[string]string{"ExecMainStatus": "0"}, nil, new(uint64)},
		{"missing exit", true, map[string]string{"NRestarts": "0"}, new(uint64), nil},
		{"malformed", true, map[string]string{"NRestarts": "bad", "ExecMainStatus": "-1"}, nil, nil},
		{"overflow", true, map[string]string{"NRestarts": "18446744073709551616", "ExecMainStatus": ""}, nil, nil},
		{"absent unit placeholder", false, map[string]string{"NRestarts": "0", "ExecMainStatus": "0"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := masquebackend.SessionDiagnostics{UnitLoaded: tc.loaded}
			observeSessionCounters(&out, tc.props)
			if !reflect.DeepEqual(out.RestartCount, tc.wantRestart) || !reflect.DeepEqual(out.ExitStatus, tc.wantExit) {
				t.Fatalf("wrong observed properties: %+v", out)
			}
		})
	}
}

func ptrSessionUint(v uint64) *uint64 { return &v }
