package wss

import (
	"context"
	"github.com/ach1992/simple-tun-link/internal/credentials"
	"github.com/ach1992/simple-tun-link/internal/stlerr"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

// No secret is needed to validate that a same-name transient unit cannot
// smuggle a different TLS verification mode, destination, or log level.
func TestR1ExactWSSUnitInvocationRejectsForeignOptions(t *testing.T) {
	expected := Command{Binary: DefaultExecutable, Args: []string{
		"client", "--log-lvl", "INFO", "--tls-verify-certificate",
		"--tls-certificate", "/var/lib/simple-tun-link/credentials/wss/lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/client-cert.pem",
		"--tls-private-key", "/var/lib/simple-tun-link/credentials/wss/lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/client-key.pem",
		"--http-headers-file", "/var/lib/simple-tun-link/credentials/wss/lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/authorization-headers",
		"-L", "udp://127.0.0.1:53001:127.0.0.1:51821?timeout_sec=0",
		"wss://198.51.100.21:59443",
	}}
	render := func(args []string) string {
		return "{ path=" + expected.Binary + " ; argv[]=" + strings.Join(args, " ") + " ; ignore_errors=no ; }"
	}
	actual := append([]string{expected.Binary}, expected.Args...)
	if !matchesExactWSSExecStart(render(actual), expected) {
		t.Fatal("rejected exact observed systemd service argv")
	}
	variants := map[string][]string{
		"dropped-tls-validation": append([]string(nil), actual[:4]...),
		"extra-untrusted-flag":   append(append([]string(nil), actual...), "--log-lvl", "DEBUG"),
		"changed-destination":    append([]string(nil), actual...),
		"different-executable":   append([]string{"/tmp/foreign-wstunnel"}, actual[1:]...),
	}
	variants["dropped-tls-validation"] = append(append([]string{}, actual[:3]...), actual[4:]...)
	variants["changed-destination"][len(actual)-1] = "wss://203.0.113.1:59443"
	for label, args := range variants {
		if matchesExactWSSExecStart(render(args), expected) {
			t.Errorf("accepted foreign %s unit", label)
		}
	}
	if matchesExactWSSExecStart(render(actual)+" argv[]=extra", expected) {
		t.Fatal("accepted ambiguous repeated argv[]")
	}
}

func TestR1RetirementRequiresPrivateDirectoryAndNeverDeletesForeign(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	link := wssTestLink()
	link.Backend = domain.BackendWireGuardWSS
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 59443, TLSServerName: "198.51.100.21"}
	id := link.ID
	listen, dial, err := GeneratePair(id, "198.51.100.21")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Clear()
	defer dial.Clear()
	if err := Stage(root, link, listen); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(root, "credentials", "wss", string(id))
	if err := WritePrivateNoReplace(filepath.Join(private, "restrictions.yaml"), []byte("test-only-original-policy\n")); err != nil {
		t.Fatal(err)
	}
	issued, err := CaptureFileIdentity(root, link)
	if err != nil {
		t.Fatal(err)
	}
	outsider := filepath.Join(private, "foreign-credential")
	if err := os.WriteFile(outsider, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RetireOwnedTLS(root, link, issued); err == nil {
		t.Fatal("deleted directory with unowned file")
	}
	if raw, err := os.ReadFile(outsider); err != nil || string(raw) != "preserve" {
		t.Fatalf("lost foreign file: %v", err)
	}
	if err := os.Remove(outsider); err != nil {
		t.Fatal(err)
	}
	if err := RetireOwnedTLS(root, link, issued); err != nil {
		t.Fatal(err)
	}
	if absent, err := TLSAbsent(root, link); err != nil || !absent {
		t.Fatalf("TLS still present: %v", err)
	}
	// An already retired Link ID must reject new private material.
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if absent, err := TLSAbsent(root, link); err != nil || absent {
		t.Fatalf("reappeared material treated absent: %v", err)
	}
	if err := os.WriteFile(filepath.Join(private, "authorization-token"), []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if absent, err := TLSAbsent(root, link); err != nil || absent {
		t.Fatal("reappeared credential treated absent")
	}
}

// An unconsumed receipt may never authorize removal of a replacement private
// file even when its name/owner/mode match the original issued generation.
func TestWSSRetirementBindsExactOriginalFilesAndPartialDeletion(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	link := wssTestLink()
	link.Backend = domain.BackendWireGuardWSS
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 59443, TLSServerName: "198.51.100.21"}
	listen, other, err := GeneratePair(link.ID, "198.51.100.21")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Clear()
	defer other.Clear()
	if err := Stage(root, link, listen); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(root, "credentials", "wss", string(link.ID))
	if err := WritePrivateNoReplace(filepath.Join(folder, "restrictions.yaml"), []byte("original-restriction-identity\n")); err != nil {
		t.Fatal(err)
	}
	issued, err := CaptureFileIdentity(root, link)
	if err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(folder, "authorization-token")
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	replacement := []byte(strings.Repeat("b", 64) + "\n")
	if err := os.WriteFile(original, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RetireOwnedTLS(root, link, issued); err == nil {
		t.Fatal("pending receipt deleted a same-name valid-mode replacement")
	}
	actual, err := os.ReadFile(original)
	if err != nil || string(actual) != string(replacement) {
		t.Fatalf("replacement lost: %v", err)
	}
	if _, err := os.Stat(filepath.Join(folder, "server-key.pem")); err != nil {
		t.Fatal("other original secrets were deleted before preflight rejected replacement", err)
	}
	// An earlier interrupted retirement may have deleted an original file.
	// Missing is idempotent; a newly appearing replacement is still rejected.
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(folder, "client-ca.pem")); err != nil {
		t.Fatal(err)
	}
	if err := RetireOwnedTLS(root, link, issued); err != nil {
		t.Fatalf("could not finish an exact partial original deletion: %v", err)
	}
	if absent, err := TLSAbsent(root, link); err != nil || !absent {
		t.Fatalf("TLS still present: %v", err)
	}
}

func TestWSSOriginalIdentityDistinguishesSelectedAndSharedAbsence(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	link := wssTestLink()
	link.Backend = domain.BackendWireGuardWSS
	link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 59443, TLSServerName: "198.51.100.21"}
	listen, dial, err := GeneratePair(link.ID, "198.51.100.21")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Clear()
	defer dial.Clear()
	if err := Stage(root, link, listen); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(root, "credentials", "wss")
	private := filepath.Join(parent, string(link.ID))
	if err := WritePrivateNoReplace(filepath.Join(private, "restrictions.yaml"), []byte("original-policy\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureFileIdentity(root, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(private, "authorization-token"), filepath.Join(private, "retained-original")); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureFileIdentity(root, link); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("selected file absence not scoped: %v", err)
	}
	if err := os.Rename(private, private+"-retained"); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureFileIdentity(root, link); stlerr.CodeOf(err) != stlerr.CodeConflict {
		t.Fatalf("selected directory absence not scoped: %v", err)
	}
	if err := os.Rename(parent, parent+"-retained"); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureFileIdentity(root, link); err == nil || stlerr.CodeOf(err) == stlerr.CodeConflict {
		t.Fatalf("shared parent failure wrongly scoped: %v", err)
	}
}

func TestWSSFingerprintReattestsSharedParentOnSuccess(t *testing.T) {
	for _, mode := range []string{"shared_parent", "selected_directory"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			link := wssTestLink()
			link.Backend = domain.BackendWireGuardWSS
			link.WSS = domain.WSSOptions{Role: "listen", TCPPort: 59443, TLSServerName: "198.51.100.21"}
			listen, dial, err := GeneratePair(link.ID, "198.51.100.21")
			if err != nil {
				t.Fatal(err)
			}
			defer listen.Clear()
			defer dial.Clear()
			if err := Stage(root, link, listen); err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(root, "credentials", "wss")
			private := filepath.Join(parent, string(link.ID))
			if err := WritePrivateNoReplace(filepath.Join(private, "restrictions.yaml"), []byte("fixture-policy\n")); err != nil {
				t.Fatal(err)
			}
			want := stlerr.CodeState
			target := parent
			if mode == "selected_directory" {
				target = private
				want = stlerr.CodeConflict
			}
			reads := 0
			got, err := captureFileIdentity(root, link, func(fd int, name string) ([]byte, error) {
				raw, err := credentials.ReadPrivateFile(fd, name)
				if err != nil {
					return nil, err
				}
				reads++
				if reads == 5 {
					if err := os.Rename(target, target+"-retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(target, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return raw, nil
			})
			if reads != 5 || stlerr.CodeOf(err) != want || got.Certificate != "" {
				t.Fatalf("wrong fingerprint scope: reads=%d err=%v", reads, err)
			}
		})
	}
}

func TestWSSSiblingGuardStateFailureRetainsSharedClassification(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	// The canonical reader must fail, not reinterpret a malformed State as
	// an empty collection of sibling guards.
	if err := os.WriteFile(filepath.Join(root, "state.json"), []byte("invalid fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	h := Host{StateRoot: root}
	_, _, err := h.verifiedSiblingGuards(context.Background(), wssTestLink().ID)
	if stlerr.CodeOf(err) != stlerr.CodeState {
		t.Fatal("shared sibling State classified as local", err)
	}
}
