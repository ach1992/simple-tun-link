package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/version"
	"golang.org/x/sys/unix"
)

func TestMenuVerifiedUpdateSourceAcceptsRealLongDNSAndRejectsExcessivePaste(t *testing.T) {
	// A legitimate DNS hostname can be longer than the short numeric-choice
	// limit, but should never cause a silent cancel before URL validation.
	source := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + ".example/install.sh"
	if len(source) <= menuInputLimit {
		t.Fatal("test hostname is not long enough to reproduce the former bug")
	}
	reader := bufio.NewReader(strings.NewReader(source + "\n"))
	got, err := readMenuAnswerBounded(reader, unix.PathMax)
	if err != nil || got != source {
		t.Fatalf("valid long mirror URL could not be read: %q, %v", got, err)
	}
	if _, err := parseVerifiedUpdate([]string{"--mirror", got, "--sha256", strings.Repeat("a", 64)}); err != nil {
		t.Fatalf("valid long mirror URL rejected by existing update parser: %v", err)
	}
	for _, length := range []int{unix.PathMax + 1, 64 * 1024} {
		input := bufio.NewReader(strings.NewReader(strings.Repeat("x", length) + "\n"))
		if _, err := readMenuAnswerBounded(input, unix.PathMax); !errors.Is(err, errMenuInputTooLong) {
			t.Fatalf("%d-byte oversized source should be rejected, got %v", length, err)
		}
	}
}

func sampleOfficialRelease(tag string, published time.Time) menuOfficialRelease {
	r := menuOfficialRelease{TagName: tag, Prerelease: true, PublishedAt: published}
	for _, name := range []string{"stl_" + tag + "_linux_amd64", "stl_" + tag + "_linux_arm64",
		"BUILD-MANIFEST.txt", "SHA256SUMS", "LICENSE"} {
		r.Assets = append(r.Assets, struct {
			Name  string `json:"name"`
			Size  int64  `json:"size"`
			State string `json:"state"`
		}{Name: name, Size: 9, State: "uploaded"})
	}
	return r
}

func TestMenuReleaseCatalogueFiltersSortsAndNeverTrustsReleaseNames(t *testing.T) {
	now := time.Date(2026, 10, 15, 5, 0, 0, 0, time.UTC)
	first := sampleOfficialRelease("v0.1.0-rc.3", now.Add(-2*time.Hour))
	other := sampleOfficialRelease("v0.1.0-rc.5", now)
	middle := sampleOfficialRelease("v0.1.0-rc.4", now.Add(-time.Hour))
	duplicate := other
	incomplete := sampleOfficialRelease("v0.1.0-rc.7", now.Add(time.Hour))
	incomplete.Assets = nil
	unsafe := sampleOfficialRelease("v0.1.0-rc.99;rm -rf /", now.Add(2*time.Hour))
	draft := sampleOfficialRelease("v0.1.0-rc.6", now.Add(3*time.Hour))
	draft.Draft = true
	payload, err := json.Marshal([]menuOfficialRelease{first, unsafe, incomplete, middle, draft, other, duplicate})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Error("unexpected release request")
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	got, err := fetchMenuOfficialReleases(context.Background(), server.Client(), server.URL)
	if err != nil || len(got) != 3 || got[0].TagName != other.TagName ||
		got[1].TagName != middle.TagName || got[2].TagName != first.TagName {
		t.Fatalf("release list invalid: %+v, error=%v", got, err)
	}
}

func TestMenuReleaseCatalogueFailsClosedOnTruncatedOrInvalidData(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		status        int
	}{
		{"empty list", "[]", 200},
		{"invalid json", `{"a":"b"}`, 200},
		{"too large", strings.Repeat(" ", menuReleaseBytesLimit+1), 200},
		{"unexpected status", "[]", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.content)
			}))
			defer server.Close()
			if got, err := fetchMenuOfficialReleases(context.Background(), server.Client(), server.URL); err == nil || len(got) != 0 {
				t.Fatalf("malformed release data accepted: %+v err=%v", got, err)
			}
		})
	}
}

func TestMenuReleaseLookupTimeoutUsesOperatorConfiguration(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		invalid bool
	}{
		{"", 30 * time.Second, false},
		{"2m", 2 * time.Minute, false},
		{"0", 0, false},
		{"invalid", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv(releaseLookupTimeoutEnv, tc.value)
			before := time.Now()
			ctx, cancel, err := menuReleaseLookupContext()
			if tc.invalid {
				if err == nil {
					cancel()
					t.Fatal("invalid lookup setting was accepted")
				}
				reason, next := menuReleaseLookupGuidance(err)
				if reason != "release_lookup_timeout_invalid" || !strings.Contains(next, releaseLookupTimeoutEnv) {
					t.Fatalf("invalid setting lacks actionable guidance: %s %s", reason, next)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			deadline, ok := ctx.Deadline()
			if tc.want == 0 {
				if ok {
					t.Fatal("explicit zero retained lookup deadline")
				}
			} else if !ok || deadline.Before(before.Add(tc.want)) || deadline.After(time.Now().Add(tc.want)) {
				t.Fatalf("unexpected lookup deadline: %v", deadline)
			}
			cancel()
			if ctx.Err() != context.Canceled {
				t.Fatal("lookup context not cancellable")
			}
		})
	}
}

func TestReleaseLookupGuidanceClassifiesFailuresWithoutLeakingNetworkError(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantReason string
		wantAction string
	}{
		{"timeout", context.DeadlineExceeded, "release_lookup_timeout", "api.github.com"},
		{"rate limit", errors.New("release catalogue returned status 429"), "github_release_api_limited", "retry later"},
		{"forbidden", errors.New("release catalogue returned status 403"), "github_release_api_limited", "retry later"},
		{"service", errors.New("release catalogue returned status 503"), "github_release_http_503", "HTTPS"},
		{"invalid json", errors.New("release catalogue is not valid JSON: private-API-token"), "release_catalogue_invalid", "unverified tag"},
		{"incomplete", errors.New("no verified complete public release was found"), "no_complete_public_release", "required artifacts"},
		{"untrusted redirect", errors.New("release API redirected outside trusted origin"), "release_origin_untrusted", "HTTPS/proxy"},
		{"unknown", errors.New("https://username:secret@proxy.example"), "release_lookup_unverified", "api.github.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reason, next := menuReleaseLookupGuidance(tc.err)
			if reason != tc.wantReason || !strings.Contains(next, tc.wantAction) ||
				strings.Contains(reason+next, "private-API-token") ||
				strings.Contains(reason+next, "username:secret") {
				t.Fatalf("lookup guidance: reason=%q next=%q", reason, next)
			}
			var out, errOut bytes.Buffer
			options := &runtimeOptions{stateRoot: filepath.Join(t.TempDir(), "no-state"),
				menuReleases: func(context.Context) ([]menuOfficialRelease, error) { return nil, tc.err }}
			if code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n0\n8\n"),
				&out, &errOut, options); code != 0 ||
				!strings.Contains(out.String(), reason) ||
				!strings.Contains(out.String(), tc.wantAction) ||
				strings.Contains(out.String()+errOut.String(), "private-API-token") ||
				strings.Contains(out.String()+errOut.String(), "username:secret") ||
				strings.Contains(out.String(), "Update complete") {
				t.Fatalf("unsafe failed release lookup: code=%d out=%q err=%q", code, out.String(), errOut.String())
			}
		})
	}
}

func TestOfflineUpdateGuidanceWithoutGitHubIsReadOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	var out, errOut bytes.Buffer
	opts := &runtimeOptions{stateRoot: root, menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
		return nil, errors.New("private diagnostic data")
	}}
	code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\no\n8\n"), &out, &errOut, opts)
	transcript := out.String() + errOut.String()
	for _, want := range []string{"OFFLINE / HTTPS MIRROR UPDATE", "docs/MIRROR.md", "docs/INSTALL.md", "No update or trust-source change"} {
		if !strings.Contains(transcript, want) {
			t.Fatalf("missing %q in transcript %q", want, transcript)
		}
	}
	if code != 0 || strings.Contains(transcript, "private diagnostic data") || strings.Contains(transcript, "Update complete") {
		t.Fatalf("unsafe offline update code=%d transcript=%q", code, transcript)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state changed: %v", err)
	}
}

func TestMenuForwardReleaseUpgradeGateRejectsDowngradesAndUnknownVersions(t *testing.T) {
	for _, tc := range []struct {
		current, target string
		allowed         bool
	}{
		{"v0.1.0-rc.4", "v0.1.0-rc.5", true},
		{"v0.1.0-rc.5", "v0.1.0-rc.5", false},
		{"v0.1.0-rc.5", "v0.1.0-rc.4", false},
		{"v0.1.0-rc.5", "v0.1.0-rc.12", true},
		{"v0.1.0-rc.5", "v0.2.0-rc.1", false},
		{"v1.0.0", "v1.0.1", false},
		{"dev-aaaa", "v0.1.0-rc.5", false},
		{"v0.1.0-rc.5", "v0.1.0-rc.5;malicious", false},
	} {
		if actual := menuRCUpgrade(tc.current, tc.target); actual != tc.allowed {
			t.Fatalf("upgrade gate current=%q target=%q got=%t", tc.current, tc.target, actual)
		}
	}
}

func TestMenuForwardStablePatchAndReleaseKindGate(t *testing.T) {
	for _, tc := range []struct {
		name, current, target string
		prerelease            bool
		allowed               bool
	}{
		{"forward stable patch", "v0.1.4", "v0.1.6", false, true},
		{"next stable patch", "v1.5.9", "v1.5.10", false, true},
		{"stable same version", "v0.1.6", "v0.1.6", false, false},
		{"stable downgrade", "v0.1.6", "v0.1.4", false, false},
		{"stable minor jump", "v0.1.6", "v0.2.0", false, false},
		{"stable major jump", "v0.1.6", "v1.0.0", false, false},
		{"RC to stable", "v0.1.6-rc.2", "v0.1.6", false, false},
		{"stable to RC", "v0.1.5", "v0.1.6-rc.2", true, false},
		{"RC forward", "v0.1.6-rc.2", "v0.1.6-rc.3", true, true},
		{"RC flagged stable", "v0.1.5", "v0.1.6-rc.2", false, false},
		{"stable flagged RC", "v0.1.5", "v0.1.6", true, false},
		{"leading zero patch", "v0.1.04", "v0.1.6", false, false},
		{"overflow patch", "v0.1.4", "v0.1.18446744073709551616", false, false},
		{"unknown installed", "dev-aabbcc", "v0.1.6", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := menuOfficialRelease{TagName: tc.target, Prerelease: tc.prerelease}
			if got := menuForwardMenuUpgrade(tc.current, release); got != tc.allowed {
				t.Fatalf("upgrade current=%q target=%q prerelease=%t got=%t want=%t", tc.current, tc.target, tc.prerelease, got, tc.allowed)
			}
		})
	}
}

func TestMenuStableForwardUpgradeReachesRootTTYGate(t *testing.T) {
	old := version.Version
	version.Version = "v0.1.4"
	t.Cleanup(func() { version.Version = old })
	release := sampleOfficialRelease("v0.1.6", time.Now())
	release.ID, release.Immutable, release.Prerelease = 321, boolPointer(true), false
	var out, errOut bytes.Buffer
	opts := &runtimeOptions{stateRoot: filepath.Join(t.TempDir(), "absent"), menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
		return []menuOfficialRelease{release}, nil
	}}
	code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n1\n8\n"), &out, &errOut, opts)
	if code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), "Stable / immutable") ||
		!strings.Contains(out.String(), "Automatic update requires a real terminal, root") ||
		strings.Contains(out.String(), "No in-place update command is recommended") ||
		strings.Contains(out.String(), "Type UPDATE") {
		t.Fatalf("forward Stable update did not reach protected terminal gate: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestMenuUpdateChoiceIsReadOnlyOutsideRealInstalledRootTTY(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	var out, errOut bytes.Buffer
	opts := &runtimeOptions{stateRoot: root, menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
		now := time.Now()
		return []menuOfficialRelease{
			sampleOfficialRelease("v0.1.0-rc.8", now),
			sampleOfficialRelease("v0.1.0-rc.7", now.Add(-time.Hour)),
			sampleOfficialRelease("v0.1.0-rc.6", now.Add(-2*time.Hour)),
		}, nil
	}}
	code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n2\n8\n"), &out, &errOut, opts)
	if code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), "v0.1.0-rc.7") ||
		!strings.Contains(out.String(), "release_version_contract_unsupported") ||
		strings.Contains(out.String(), "bash -o pipefail") ||
		strings.Contains(out.String(), "Update complete") {
		t.Fatalf("untrusted menu tried to update: code=%d out=%s errors=%s", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("menu changed local State: %v", err)
	}
}

func TestMenuUpdateOfflineFallbackAndRejectedInstallerInput(t *testing.T) {
	var out, errOut bytes.Buffer
	opts := &runtimeOptions{stateRoot: filepath.Join(t.TempDir(), "absent"),
		menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
			return nil, errors.New("secret network diagnostic must not be printed")
		}}
	if code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n0\n8\n"), &out, &errOut, opts); code != 0 ||
		!strings.Contains(out.String(), "Cannot verify the official release list") ||
		strings.Contains(out.String()+errOut.String(), "secret network diagnostic") {
		t.Fatalf("offline fallback was unsafe: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if err := menuRunCanonicalUpdate(context.Background(), menuOfficialRelease{TagName: "v0.1.0;bad"}, &out, &errOut); err == nil {
		t.Fatal("unsafe tag reached installer")
	}
}

// After privileged update execution, success requires the actual installed
// binary to attest to the selected exact version and an embedded commit.
func TestUpdateFailureReasonNeverExposesWrappedUntrustedContent(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("cannot download official tagged installer: username:PRIVATE_SENTINEL@proxy.example"),
			"tagged_installer_download_unverified"},
		{errors.New("tagged installer failed Bash syntax check"), "tagged_installer_syntax_unverified"},
		{errors.New("official tagged installer HTTP status 503"), "tagged_installer_http_failure"},
		{errors.New("canonical updater exited unsuccessfully or was interrupted"), "canonical_updater_failed_or_interrupted"},
		{errors.New("installer returned success but installed version/commit could not be verified"), "installed_identity_unverified"},
		{errors.New("unexpected command details PRIVATE_SENTINEL"), "canonical_update_completion_unverified"},
	} {
		category := menuUpdateFailureCategory(tc.err)
		if category != tc.want || strings.Contains(category, "PRIVATE_SENTINEL") {
			t.Fatalf("unsafe update reason: %q (wanted %q)", category, tc.want)
		}
	}
}

func TestMenuUpdatedExecutableIdentityVerification(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		ok         bool
	}{
		{"verified", `{"schema_version":1,"version":"v0.1.0-rc.6","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, true},
		{"wrong version", `{"schema_version":1,"version":"v0.1.0-rc.5","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, false},
		{"missing commit", `{"schema_version":1,"version":"v0.1.0-rc.6"}`, false},
		{"untrusted commit", `{"schema_version":1,"version":"v0.1.0-rc.6","commit":"partial"}`, false},
		{"incompatible schema", `{"schema_version":2,"version":"v0.1.0-rc.6","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, false},
		{"garbled", `{"schema_version"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := menuInstalledVersionMatches([]byte(tc.data), "v0.1.0-rc.6"); got != tc.ok {
				t.Fatalf("installed identity verification=%t, want %t", got, tc.ok)
			}
		})
	}
}

func TestMenuRootUpdateRejectsMutableMissingAndAmbiguousReleaseTrust(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{"immutable", `{"id":42,"tag_name":"v0.1.0-rc.6","immutable":true}`, true},
		{"false", `{"id":42,"tag_name":"v0.1.0-rc.6","immutable":false}`, false},
		{"missing", `{"id":42,"tag_name":"v0.1.0-rc.6"}`, false},
		{"null", `{"id":42,"tag_name":"v0.1.0-rc.6","immutable":null}`, false},
		{"missing release ID", `{"tag_name":"v0.1.0-rc.6","immutable":true}`, false},
		{"zero release ID", `{"id":0,"tag_name":"v0.1.0-rc.6","immutable":true}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var release menuOfficialRelease
			if err := json.Unmarshal([]byte(tc.raw), &release); err != nil {
				t.Fatal(err)
			}
			if got := menuReleaseImmutable(release); got != tc.want {
				t.Fatalf("release trust %t, want %t", got, tc.want)
			}
			if !tc.want {
				var out, errOut bytes.Buffer
				err := menuRunCanonicalUpdate(context.Background(), release, &out, &errOut)
				if err == nil || !strings.Contains(err.Error(), "confirmed immutable") || out.Len() != 0 || errOut.Len() != 0 {
					t.Fatalf("untrusted metadata passed root-execution guard: %v; %q; %q", err, out.String(), errOut.String())
				}
			}
		})
	}
	var release menuOfficialRelease
	if err := json.Unmarshal([]byte(`{"id":42,"tag_name":"v0.1.0-rc.6","immutable":"true"}`), &release); err == nil {
		t.Fatal("malformed immutable field was accepted")
	}
}

func TestMenuMutablePublishedUpgradeRemainsVisibleButManualOnly(t *testing.T) {
	original := version.Version
	version.Version = "v0.1.0-rc.5"
	t.Cleanup(func() { version.Version = original })
	for _, tc := range []struct {
		name      string
		immutable *bool
	}{
		{"mutable", boolPointer(false)},
		{"missing", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "absent")
			release := sampleOfficialRelease("v0.1.0-rc.99", time.Now())
			release.ID, release.Immutable = 123, tc.immutable
			var out, errOut bytes.Buffer
			opts := &runtimeOptions{stateRoot: root, menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
				return []menuOfficialRelease{release}, nil
			}}
			code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n1\n8\n"), &out, &errOut, opts)
			if code != 0 || errOut.Len() != 0 ||
				!strings.Contains(out.String(), "Automatic root update is disabled") ||
				!strings.Contains(out.String(), "manual only") ||
				!strings.Contains(out.String(), "Do not pipe a mutable-tag download") ||
				strings.Contains(out.String(), "Type UPDATE") ||
				strings.Contains(out.String(), "Update complete") {
				t.Fatalf("mutable release update behavior unsafe: code=%d out=%q err=%q", code, out.String(), errOut.String())
			}
			if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("mutable release changed State: %v", err)
			}
		})
	}
}

func boolPointer(v bool) *bool { return &v }

func TestMenuImmutableReleaseStillNeedsInstalledRootRealTTY(t *testing.T) {
	old := version.Version
	version.Version = "v0.1.0-rc.5"
	t.Cleanup(func() { version.Version = old })
	root := filepath.Join(t.TempDir(), "absent")
	release := sampleOfficialRelease("v0.1.0-rc.6", time.Now())
	release.ID, release.Immutable = 321, boolPointer(true)
	var out, errOut bytes.Buffer
	opts := &runtimeOptions{stateRoot: root, menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
		return []menuOfficialRelease{release}, nil
	}}
	code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n1\n1\n8\n"), &out, &errOut, opts)
	if code != 0 || errOut.Len() != 0 ||
		!strings.Contains(out.String(), "Pre-release / immutable") ||
		!strings.Contains(out.String(), "Automatic update requires a real terminal, root") ||
		strings.Contains(out.String(), "Automatic root update is disabled") ||
		strings.Contains(out.String(), "Type UPDATE") || strings.Contains(out.String(), "Update complete") {
		t.Fatalf("immutable release bypassed TTY/root gate: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("noninteractive immutable release changed State: %v", err)
	}
}

// A mirror-only or air-gapped host must not even attempt the GitHub API to
// reach its pinned Update method. A non-installed/non-TTY menu remains safe.
func TestMenuPinnedUpdateSourceSkipsGitHubAndRequiresInstalledRootTTY(t *testing.T) {
	for _, method := range []string{"2", "4"} {
		t.Run(method, func(t *testing.T) {
			var calls int
			var out, errOut bytes.Buffer
			opts := &runtimeOptions{
				stateRoot: filepath.Join(t.TempDir(), "uncreated"),
				menuReleases: func(context.Context) ([]menuOfficialRelease, error) {
					calls++
					return nil, errors.New("PRIVATE_API_SENTINEL")
				},
			}
			code := runWithRuntimeInput([]string{"menu"}, strings.NewReader("6\n"+method+"\n8\n"), &out, &errOut, opts)
			combined := out.String() + errOut.String()
			if code != 0 || calls != 0 || !strings.Contains(combined, "OFFLINE / HTTPS MIRROR UPDATE") ||
				!strings.Contains(combined, "installed /usr/local/bin/stl") ||
				strings.Contains(combined, "PRIVATE_API_SENTINEL") || strings.Contains(combined, "Type UPDATE") {
				t.Fatalf("pinned menu attempted GitHub or bypassed root/TTY gate: code=%d lookups=%d transcript=%q", code, calls, combined)
			}
		})
	}
}

// This tests the exact menu consent and argument forwarding with a harmless
// fake execution function. Production always passes the existing installed
// root/TTY gate and verifiedUpdateCommand; the fake never executes a script.
func TestMenuPinnedUpdateConsentAndCLIParity(t *testing.T) {
	digest := strings.Repeat("a", 64)
	local := filepath.Join("/root/stl", updateTestFilename())
	cases := []struct {
		name, method, source, sha, confirm string
		wantRun, wantExit                  bool
	}{
		{"local approved", "--local", local, digest, "UPDATE", true, true},
		{"mirror approved", "--mirror", "https://mirror.example.com/install.sh", digest, "UPDATE", true, true},
		{"local no consent", "--local", local, digest, "NO", false, false},
		{"mirror empty consent", "--mirror", "https://mirror.example.com/install.sh", digest, "", false, false},
		{"invalid digest", "--local", local, "not-an-independent-digest", "UPDATE", false, false},
		{"foreign local file", "--local", "/tmp/stl-helper.sh", digest, "UPDATE", false, false},
		{"insecure mirror", "--mirror", "http://mirror.example.com/install.sh", digest, "UPDATE", false, false},
		{"credential mirror", "--mirror", "https://name:SECRET@mirror.example.com/install.sh", digest, "UPDATE", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.NewReader(tc.source + "\n" + tc.sha + "\n" + tc.confirm + "\n")
			var out, errOut bytes.Buffer
			var calls int
			code := menuUpdatePinned(input, bufio.NewReader(input), &out, &errOut, tc.method, true,
				func(args []string, stdout, stderr io.Writer) int {
					calls++
					want := []string{tc.method, tc.source, "--sha256", tc.sha}
					if !reflect.DeepEqual(args, want) {
						t.Fatalf("menu passed a different command: got=%q want=%q", args, want)
					}
					return 0
				})
			if (calls == 1) != tc.wantRun || (code == menuUpdatedExecutable) != tc.wantExit {
				t.Fatalf("invalid attempt: code=%d calls=%d out=%q err=%q", code, calls, out.String(), errOut.String())
			}
			if strings.Contains(out.String()+errOut.String(), "SECRET") {
				t.Fatal("untrusted mirror credentials reached output")
			}
			if tc.wantRun && (!strings.Contains(out.String(), "Independent SHA256") ||
				!strings.Contains(out.String(), "Restart STL")) {
				t.Fatal("approved pinned source did not display review/finish")
			}
		})
	}
}

func TestMenuPinnedUpdateFailedAttemptAlwaysExitsStaleMenu(t *testing.T) {
	input := strings.NewReader("https://mirror.example.com/install.sh\n" + strings.Repeat("b", 64) + "\nUPDATE\n")
	var out, errOut bytes.Buffer
	code := menuUpdatePinned(input, bufio.NewReader(input), &out, &errOut, "--mirror", true,
		func([]string, io.Writer, io.Writer) int { return 1 })
	if code != menuUpdatedExecutable || !strings.Contains(out.String(), "Inspect version, install-record") {
		t.Fatalf("failed canonical update resumed stale Engine: code=%d out=%q", code, out.String())
	}
}

func TestMenuPlainMirrorReleaseAssetConsentAndNoGitHub(t *testing.T) {
	url := "https://mirror.example.com/releases/v0.1.99/" + updateTestFilename()
	for _, tc := range []struct {
		name, input       string
		eligible, wantRun bool
		wantCode          int
	}{
		{"approved", url + "\nUPDATE\n", true, true, menuUpdatedExecutable},
		{"cancelled", url + "\nNO\n", true, false, 0},
		{"invalid origin", "http://mirror.example.com/" + updateTestFilename() + "\nUPDATE\n", true, false, 0},
		{"no TTY", url + "\nUPDATE\n", false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.NewReader(tc.input)
			var out, errOut bytes.Buffer
			count := 0
			code := menuUpdateReleaseAsset(input, bufio.NewReader(input), &out, &errOut, tc.eligible,
				func(args []string, _, _ io.Writer) int {
					count++
					if !reflect.DeepEqual(args, []string{"--url", url}) {
						t.Fatalf("mirror menu changed release URL: %q", args)
					}
					return 0
				})
			if code != tc.wantCode || (count == 1) != tc.wantRun {
				t.Fatalf("release asset consent wrong: code=%d count=%d stdout=%q stderr=%q",
					code, count, out.String(), errOut.String())
			}
			if tc.eligible && !strings.Contains(out.String(), "TLS") {
				t.Fatalf("no operator-host trust warning: %q", out.String())
			}
		})
	}
}
