package masquehost

import (
	"encoding/json"
	"strings"
	"testing"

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
