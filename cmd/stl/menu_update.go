package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ach1992/simple-tun-link/internal/linux"
	"github.com/ach1992/simple-tun-link/internal/state"
	"github.com/ach1992/simple-tun-link/internal/version"
	"golang.org/x/sys/unix"
)

const (
	menuOfficialReleasesURL = "https://api.github.com/repos/ach1992/simple-tun-link/releases?per_page=15"
	menuUpdatedExecutable   = 106 // internal menu loop sentinel; never a CLI exit status
	// The official GitHub API returns entire release notes and asset metadata
	// for all 15 candidates. The real v0.1.14 list already exceeds 256 KiB;
	// keep a bounded 1 MiB response instead of incorrectly refusing valid tags.
	menuReleaseBytesLimit = 1024 * 1024
)

var menuReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$`)
var menuRCVersion = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)-rc\.([0-9]+)$`)
var menuStableVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type menuOfficialRelease struct {
	ID          int64     `json:"id"`
	Immutable   *bool     `json:"immutable"`
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name  string `json:"name"`
		Size  int64  `json:"size"`
		State string `json:"state"`
	} `json:"assets"`
}

// A release's asset names alone are NOT source trust. GitHub guarantees
// tag/asset immutability only for explicitly immutable published releases;
// unknown or mutable releases remain visible but cannot run a root updater.
func menuReleaseImmutable(release menuOfficialRelease) bool {
	return release.ID > 0 && release.Immutable != nil && *release.Immutable
}

func menuReleaseComplete(release menuOfficialRelease) bool {
	if release.Draft || release.PublishedAt.IsZero() ||
		!menuReleaseTag.MatchString(release.TagName) {
		return false
	}
	names := make(map[string]bool, len(release.Assets))
	for _, asset := range release.Assets {
		if asset.Size > 0 && asset.State == "uploaded" {
			names[asset.Name] = true
		}
	}
	for _, want := range []string{
		"stl_" + release.TagName + "_linux_amd64",
		"stl_" + release.TagName + "_linux_arm64",
		"BUILD-MANIFEST.txt", "SHA256SUMS", "LICENSE",
	} {
		if !names[want] {
			return false
		}
	}
	return true
}

// The only remote input is GitHub's official releases API at a fixed
// HTTPS origin. Tag names become arguments/data, NEVER executable shell.
// No credentials, state, systemctl calls or kernel reads are sent.
func fetchMenuOfficialReleases(ctx context.Context, client *http.Client, endpoint string) ([]menuOfficialRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "simple-tun-link-operator")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release catalogue returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, menuReleaseBytesLimit+1))
	if err != nil || len(body) > menuReleaseBytesLimit {
		return nil, errors.New("release catalogue could not be read within size limit")
	}
	var raw []menuOfficialRelease
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("release catalogue is not valid JSON: %w", err)
	}
	got := make([]menuOfficialRelease, 0, len(raw))
	seen := map[string]bool{}
	for _, release := range raw {
		if !menuReleaseComplete(release) || seen[release.TagName] {
			continue
		}
		seen[release.TagName] = true
		got = append(got, release)
	}
	sort.SliceStable(got, func(i, j int) bool {
		return got[i].PublishedAt.After(got[j].PublishedAt)
	})
	if len(got) > 10 {
		got = got[:10]
	}
	if len(got) == 0 {
		return nil, errors.New("no verified complete public release was found")
	}
	return got, nil
}

func menuPublicReleases(ctx context.Context, options *runtimeOptions) ([]menuOfficialRelease, error) {
	if options != nil && options.menuReleases != nil {
		return options.menuReleases(ctx)
	}
	return fetchMenuOfficialReleases(ctx, menuReleaseHTTPClient(), menuOfficialReleasesURL)
}

const (
	releaseLookupTimeoutEnv     = "STL_RELEASE_LOOKUP_TIMEOUT"
	defaultReleaseLookupTimeout = 30 * time.Second
)

// The caller's cancellable operation context owns the lookup deadline.
// Catalogue and exact-tag requests use the same policy.
func menuReleaseHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || len(via) > 2 {
				return errors.New("release API redirected outside trusted origin")
			}
			return nil
		},
	}
}

func menuReleaseLookupContext() (context.Context, context.CancelFunc, error) {
	d, err := configuredOperationTimeout(releaseLookupTimeoutEnv, defaultReleaseLookupTimeout)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := signalOperationContext(d)
	return ctx, cancel, nil
}

// RC updates are limited to forward candidates on the same major/minor/patch
// release line. Stable patch updates have their own strictly forward gate.
// New major/minor lines need migration review, never a silent downgrade.
func menuRCUpgrade(current, target string) bool {
	a, b := menuRCVersion.FindStringSubmatch(current), menuRCVersion.FindStringSubmatch(target)
	if len(a) != 5 || len(b) != 5 {
		return false
	}
	for i := 1; i <= 3; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	oldRC, errOld := strconv.ParseUint(a[4], 10, 32)
	newRC, errNew := strconv.ParseUint(b[4], 10, 32)
	return errOld == nil && errNew == nil && newRC > oldRC
}

// Stable patches within the same major/minor line are eligible for the
// canonical updater. Reject cross-line migrations, prereleases, downgrades,
// ambiguous leading-zero components, and overflowing patch versions.
func menuStablePatchUpgrade(current, target string) bool {
	a, b := menuStableVersion.FindStringSubmatch(current), menuStableVersion.FindStringSubmatch(target)
	if len(a) != 4 || len(b) != 4 || a[1] != b[1] || a[2] != b[2] {
		return false
	}
	oldPatch, oldErr := strconv.ParseUint(a[3], 10, 64)
	newPatch, newErr := strconv.ParseUint(b[3], 10, 64)
	return oldErr == nil && newErr == nil && newPatch > oldPatch
}

// Release type is checked independently of the tag spelling; the official
// immutable-release and installed-root/TTY gates remain separate and required.
func menuForwardMenuUpgrade(current string, release menuOfficialRelease) bool {
	if release.Prerelease {
		return menuRCUpgrade(current, release.TagName)
	}
	return menuStablePatchUpgrade(current, release.TagName)
}

// Only verified same-line older Stable releases whose historical State
// reader is explicitly known may be selected for a controlled downgrade.
func menuStablePatchDowngrade(current, target string) bool {
	a, b := menuStableVersion.FindStringSubmatch(current), menuStableVersion.FindStringSubmatch(target)
	if len(a) != 4 || len(b) != 4 || a[1] != b[1] || a[2] != b[2] {
		return false
	}
	previous, e1 := strconv.ParseUint(a[3], 10, 64)
	selected, e2 := strconv.ParseUint(b[3], 10, 64)
	_, contract := publishedStateSchema(target)
	return e1 == nil && e2 == nil && contract == nil && selected < previous
}

func menuCanUpdateNow(input io.Reader, out io.Writer) bool {
	in, inOK := input.(*os.File)
	_, outOK := menuTerminal(out)
	executable, err := os.Executable()
	if err != nil {
		return false
	}
	realExecutable, err := filepath.EvalSymlinks(executable)
	return inOK && input == os.Stdin && out == os.Stdout && terminalIsInteractive(in) &&
		outOK && err == nil && os.Geteuid() == 0 && realExecutable == "/usr/local/bin/stl"
}

// Check the installed program's version metadata after the canonical
// updater returns. It is not an independent supply-chain attestation.
func menuInstalledVersionMatches(raw []byte, tag string) bool {
	var found struct {
		SchemaVersion int    `json:"schema_version"`
		Version       string `json:"version"`
		Commit        string `json:"commit"`
	}
	if err := json.Unmarshal(raw, &found); err != nil {
		return false
	}
	return found.SchemaVersion == jsonSchemaVersion && found.Version == tag &&
		regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(found.Commit)
}

// The canonical installer remains the ONLY updater/rollback authority.
// No second install/rollback/State/network engine is implemented here.
func menuRunCanonicalUpdate(ctx context.Context, release menuOfficialRelease, out, errOut io.Writer) error {
	// Run the CURRENT installed, byte-identical embedded canonical installer,
	// never arbitrary older downloaded shell source during a downgrade.
	if !menuReleaseImmutable(release) {
		return errors.New("automatic update requires a confirmed immutable GitHub release")
	}
	if os.Geteuid() != 0 {
		return errors.New("canonical update requires root")
	}
	tag := release.TagName
	if !menuReleaseTag.MatchString(tag) ||
		(!menuForwardMenuUpgrade(version.Version, release) &&
			(release.Prerelease || !menuStablePatchDowngrade(version.Version, tag))) {
		return errors.New("invalid or incompatible official release selection")
	}
	var child menuInstallerOutput
	stdout, stderr := child.streamsVisible(out, errOut)
	menuNotice(out, "INFO", "Running embedded canonical installer with exact release verification and State ownership locks.")
	if err := runEmbeddedInstaller(ctx, stdout, stderr, "update", "--version", tag, "--backends", "native"); err != nil {
		child.failure(out, "update", err, ctx)
		return errors.New("canonical updater exited unsuccessfully or was interrupted")
	}
	// Process success alone is not delivery; verify installed binary identity.
	verified, err := exec.CommandContext(ctx, "/usr/local/bin/stl", "version", "--json").Output()
	if err != nil || !menuInstalledVersionMatches(verified, tag) {
		return errors.New("installer returned success but installed version/commit could not be verified")
	}
	return nil
}

// Execute only the previously selected installer; output is untrusted
// (Bash/APT/other subprocesses). Keep process status and operator recovery
// status while retaining full child diagnostics for the local operator.
func menuRunCanonicalUpdateProcess(ctx context.Context, path, tag string, out io.Writer) error {
	var childOutput menuInstallerOutput
	childStdout, childStderr := childOutput.streamsVisible(out, out)
	command := exec.CommandContext(ctx, "/bin/bash", path, "update", "--version", tag, "--backends", "native")
	command.Stdout, command.Stderr, command.Stdin = childStdout, childStderr, os.Stdin
	// Do not let caller-controlled shell startup/loader environment execute
	// before the canonical root installer (also used by PREPARE).
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C", "HOME=/root"}
	var err error
	command.Env, err = withDownloadTimeoutEnvironment(command.Env)
	if err != nil {
		return err
	}
	menuNotice(out, "INFO", "Running canonical updater. Detailed installer output follows; final status will appear below.")
	if err := command.Run(); err != nil {
		childOutput.failure(out, "update", err, ctx)
		return errors.New("canonical updater exited unsuccessfully or was interrupted")
	}
	return nil
}

// Failure detail may include network/proxy or filesystem paths. Categorize
// only our own fixed messages; arbitrary wrapped errors are never displayed.
func menuUpdateFailureCategory(err error) string {
	if err == nil {
		return ""
	}
	switch message := err.Error(); {
	case strings.HasPrefix(message, "cannot download official tagged installer"):
		return "tagged_installer_download_unverified"
	case strings.HasPrefix(message, "official tagged installer HTTP status"):
		return "tagged_installer_http_failure"
	case message == "tagged installer incomplete or exceeds size limit":
		return "tagged_installer_incomplete"
	case message == "tagged installer failed Bash syntax check":
		return "tagged_installer_syntax_unverified"
	case message == "canonical updater exited unsuccessfully or was interrupted":
		return "canonical_updater_failed_or_interrupted"
	case message == "installer returned success but installed version/commit could not be verified":
		return "installed_identity_unverified"
	case strings.Contains(message, "private root staging directory"),
		message == "cannot stage verified installer privately":
		return "private_staging_unavailable"
	case message == "invalid official release tag",
		message == "automatic update requires a confirmed immutable GitHub release",
		message == "canonical update requires root":
		return "canonical_update_admission_blocked"
	default:
		return "canonical_update_completion_unverified"
	}
}

// Remote catalogue errors are data, never trusted diagnostic text.
// Only exact known public categories are shown; arbitrary network errors
// can contain tokens, proxies, or untrusted URL components.
func menuReleaseLookupGuidance(err error) (reason, next string) {
	if err == nil {
		return "", ""
	}
	if strings.HasPrefix(err.Error(), releaseLookupTimeoutEnv+" must be ") {
		return "release_lookup_timeout_invalid", "Set STL_RELEASE_LOOKUP_TIMEOUT to a valid duration, for example 30s or 2m (0 disables the outer deadline), then retry."
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "release_lookup_timeout", "Check reachability of api.github.com, then retry the Update menu; no download or update was started."
	}
	message := err.Error()
	const httpPrefix = "release catalogue returned status "
	if strings.HasPrefix(message, httpPrefix) {
		status, convErr := strconv.Atoi(strings.TrimPrefix(message, httpPrefix))
		if convErr == nil && status >= 100 && status <= 599 {
			if status == 403 || status == 429 {
				return "github_release_api_limited", "GitHub returned an API access/rate-limit response. Check GitHub Releases in a browser and retry later."
			}
			return fmt.Sprintf("github_release_http_%d", status), "Check GitHub Releases availability and HTTPS access, then retry; no update started."
		}
	}
	switch {
	case strings.HasPrefix(message, "release catalogue is not valid JSON"),
		message == "release catalogue could not be read within size limit":
		return "release_catalogue_invalid", "The release response was incomplete or malformed. Check GitHub Releases and retry later; do not install an unverified tag."
	case message == "no verified complete public release was found":
		return "no_complete_public_release", "Open official GitHub Releases and check the required artifacts; only complete published releases may update automatically."
	case message == "release API redirected outside trusted origin":
		return "release_origin_untrusted", "GitHub release inspection redirected unexpectedly. Check HTTPS/proxy settings; do not override origin validation."
	default:
		return "release_lookup_unverified", "Check reachability of api.github.com and official GitHub Releases, then retry the read-only lookup."
	}
}

// The interface can choose an exact official release. Only a fresh owner
// confirmation on a real root-owned STL installation can run the canonical
// updater. Scripts/redirected sessions always receive copyable guidance.
func menuPrintManualUpdate(out io.Writer, selected string) {
	menuSection(out, "Manual update / independent verification")
	menuField(out, "Release", "https://github.com/ach1992/simple-tun-link/releases/tag/"+selected)
	menuField(out, "Runbook", "https://github.com/ach1992/simple-tun-link/blob/main/docs/INSTALL.md")
	menuProse(out, "Verify the intended source, tag and release artifact checksums independently before following the canonical installer runbook.")
	menuProse(out, "Do not pipe a mutable-tag download into a privileged shell.")
}

// A mirror or offline bundle is never silently adopted as a trust source.
// This path only explains the existing pinned canonical installer; it does
// not read foreign files or attempt an unauthenticated root update.
func menuPrintOfflineUpdate(out io.Writer) {
	menuSection(out, "Offline / HTTPS mirror Update")
	menuProse(out, "A mirror can simply copy the official GitHub Release assets unchanged. Choose its versioned HTTPS local-install.sh file; no mirror generator, publisher key, GitHub API or per-install typed SHA256 is needed. The operator is responsible for trusting the chosen HTTPS server.")
	menuField(out, "HTTPS mirror", "https://github.com/ach1992/simple-tun-link/blob/main/docs/MIRROR.md#simple-copy-as-is-mirror-recommended")
	menuField(out, "Local file", "https://github.com/ach1992/simple-tun-link/blob/main/docs/INSTALL.md#local-installation-choose-a-published-asset")
	menuProse(out, "Simple HTTPS release-file Update (no user-supplied SHA256 or separate signer):")
	menuField(out, "Mirror file", "sudo stl update --url https://YOUR_MIRROR/releases/vX.Y.Z/stl_vX.Y.Z_linux_ARCH_local-install.sh")
	menuProse(out, "For an initial installation, download the same official release file into root-owned /root/stl and execute it; see docs/MIRROR.md. GitHub's official release asset URL is also supported.")
	menuProse(out, "Optional independently pinned or publisher-signed advanced paths remain available:")
	menuField(out, "Pinned local", "sudo stl update --local /root/stl/stl_vX.Y.Z_linux_ARCH_local-install.sh --sha256 TRUSTED_FILE_SHA256")
	menuField(out, "Pinned bootstrap", "sudo stl update --mirror https://YOUR_MIRROR/install.sh --sha256 TRUSTED_BOOTSTRAP_SHA256")
	menuField(out, "Signed bootstrap", "sudo stl update --signed-mirror https://YOUR_MIRROR/install.sh (after key enrollment)")
	menuProse(out, "Only pinned modes need an independently obtained digest. Do not use curl | bash for root installation.")
	menuProse(out, "No update or trust-source change was performed by this screen.")
}

// Choose the distribution source BEFORE trying GitHub. A host with only a
// trusted HTTPS mirror or a local transfer must not need api.github.com even
// for a read-only menu screen. No mirror URL or digest is persisted.
func menuUpdate(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions) int {
	menuScreen(out, "Update / choose source")
	menuField(out, "Installed", safeMenuText(version.Version))
	menuOption(out, "1", "Official GitHub releases", "Browse complete immutable releases")
	menuOption(out, "2", "Verified local file", "Offline; requires independent SHA256")
	menuOption(out, "3", "HTTPS release file", "Direct official asset copy; no manual SHA256 or GitHub API")
	menuOption(out, "4", "Pinned HTTPS bootstrap", "Advanced; requires independent SHA256")
	menuOption(out, "5", "Publisher-signed HTTPS bootstrap", "Advanced; requires enrolled key")
	menuOption(out, "o", "Offline instructions", "File transfer and trust guidance")
	menuOption(out, "0", "Back", "No changes")
	fmt.Fprint(out, "Choose update source (Enter cancels): ")
	choice, err := readMenuAnswer(reader)
	if errors.Is(err, io.EOF) || (err == nil && (choice == "" || choice == "0" || strings.EqualFold(choice, "q"))) {
		menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
		return 0
	}
	if err != nil {
		menuNotice(out, "WARNING", "Invalid update-source selection; nothing changed.")
		return 2
	}
	switch strings.ToLower(choice) {
	case "1":
		return menuUpdateOfficial(input, reader, out, errOut, options)
	case "2":
		return menuUpdatePinned(input, reader, out, errOut, "--local", menuCanUpdateNow(input, out), verifiedUpdateCommand)
	case "3":
		return menuUpdateReleaseAsset(input, reader, out, errOut, menuCanUpdateNow(input, out), verifiedUpdateCommand)
	case "4":
		return menuUpdatePinned(input, reader, out, errOut, "--mirror", menuCanUpdateNow(input, out), verifiedUpdateCommand)
	case "5":
		return menuUpdateSignedMirror(input, reader, out, errOut, menuCanUpdateNow(input, out), signedMirrorUpdateCommand)
	case "o":
		menuPrintOfflineUpdate(out)
		return 0
	default:
		menuNotice(out, "WARNING", "Choose 1, 2, 3, 4, 5, o or 0; no update started.")
		return 2
	}
}

// The regular mirror path consumes an unchanged official self-contained
// release asset over HTTPS. Only the chosen host's TLS authenticity is
// assumed: neither the downloaded asset nor a hash from the same host can
// independently prove GitHub publisher identity.
func menuUpdateReleaseAsset(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	eligible bool, execute func([]string, io.Writer, io.Writer) int) int {
	menuScreen(out, "Update / HTTPS release file")
	menuProse(out, "Copy the original GitHub Release files to your HTTPS server, then enter the direct architecture-matched local-install.sh file URL. No separate Mirror bootstrap, publisher key or manual SHA256 is required.")
	menuNotice(out, "WARNING", "You must trust the selected HTTPS host and any redirects. TLS protects transport but does not independently prove the files came from GitHub.")
	if !eligible {
		menuNotice(out, "INFO", "HTTPS release-file Update requires the installed /usr/local/bin/stl running as root in a real terminal; nothing changed.")
		return 0
	}
	fmt.Fprint(out, "HTTPS release file URL (Enter cancels): ")
	source, err := readMenuAnswerBounded(reader, unix.PathMax)
	if err != nil || source == "" || source == "0" || strings.EqualFold(source, "q") {
		menuNotice(out, "INFO", "Release-file Update cancelled. Nothing changed.")
		return 0
	}
	if _, err := verifyUpdateReleaseAssetURL(source); err != nil {
		menuNotice(out, "WARNING", "Invalid HTTPS release file, CPU architecture or URL; no update attempted.")
		return 0
	}
	menuSection(out, "Review / before Update")
	menuField(out, "HTTPS file", source)
	menuNotice(out, "WARNING", "UPDATE will download and execute the file you explicitly selected, then run canonical installation with its embedded integrity/ownership checks. Installed binary and selected signed-APT packages may change; preserve State and credentials.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Fresh terminal confirmation unavailable; nothing changed.")
		return 2
	}
	fmt.Fprintf(out, "Type %s to update from this HTTPS file (Enter cancels): ", menuActionToken(out, "UPDATE"))
	answer, err := readMenuAnswer(reader)
	if err != nil || answer != "UPDATE" {
		menuNotice(out, "INFO", "Release-file Update cancelled. Nothing changed.")
		return 0
	}
	if code := execute([]string{"--url", source}, out, errOut); code != 0 {
		menuNotice(out, "FAILED", "Release-file Update did not complete; inspect installed version, install-record, dpkg --audit and retained recovery before retrying.")
		return menuUpdatedExecutable
	}
	menuNotice(out, "OK", "Release-file Update completed. Restart STL and verify saved Links separately.")
	return menuUpdatedExecutable
}

// Publisher-signed Update uses the existing canonical installer once the
// independently enrolled key and detached release signature are verified.
// This UI never enrolls a key based on a Mirror's untrusted response.
func menuUpdateSignedMirror(input io.Reader, reader *bufio.Reader, out, errOut io.Writer,
	eligible bool, execute func([]string, io.Writer, io.Writer) int) int {
	menuScreen(out, "Update / publisher-signed HTTPS mirror")
	menuField(out, "Trust", "Locally enrolled publisher Ed25519 key (independent fingerprint)")
	menuField(out, "Enrollment", "sudo stl mirror-key enroll --file /root/stl/publisher.pem --fingerprint TRUSTED_SHA256")
	menuProse(out, "No SHA256 needs to be copied for each new release. Signed release metadata must be fresh, compatible and newer; the downloaded bootstrap is still checked byte-for-byte before execution.")
	if !eligible {
		menuNotice(out, "INFO", "Signed Mirror Update requires the installed root STL, a real terminal and independently enrolled publisher key. Nothing changed.")
		return 0
	}
	fmt.Fprint(out, "Publisher-signed HTTPS Mirror URL (https://HOST/install.sh; Enter cancels): ")
	source, err := readMenuAnswerBounded(reader, unix.PathMax)
	if err != nil || source == "" || source == "0" || strings.EqualFold(source, "q") {
		menuNotice(out, "INFO", "Signed Mirror Update cancelled. Nothing changed.")
		return 0
	}
	if verifyUpdateMirrorURL(source) != nil {
		menuNotice(out, "WARNING", "Signed Mirror HTTPS origin is invalid; no update attempted.")
		return 0
	}
	menuSection(out, "Review / before authenticated Update")
	menuField(out, "Source", source)
	menuNotice(out, "WARNING", "Only an independently enrolled publisher key can authorize this update. Installed binary and selected signed-APT packages may change; preserve protected State/credentials and inspect partial failures.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Fresh terminal confirmation unavailable; nothing changed.")
		return 2
	}
	fmt.Fprintf(out, "Type %s to verify signature and update (Enter cancels): ", menuActionToken(out, "UPDATE"))
	answer, err := readMenuAnswer(reader)
	if err != nil || answer != "UPDATE" {
		menuNotice(out, "INFO", "Signed Mirror Update cancelled. Nothing changed.")
		return 0
	}
	// Any attempted installer may have mutated binary/package state, even if
	// the subprocess failed. Never continue an outdated in-memory menu.
	if code := execute([]string{"--signed-mirror", source}, out, errOut); code != 0 {
		menuNotice(out, "FAILED", "Signed Mirror Update did not complete; inspect installed version, trust record and package recovery before retrying.")
		return menuUpdatedExecutable
	}
	menuNotice(out, "OK", "Signed Mirror Update verified. Restart STL and verify protected Links separately.")
	return menuUpdatedExecutable
}

// The existing CLI is the ONLY local/mirror first hop and calls the one
// canonical installer. The injectable function here permits non-privileged
// menu-consent tests, never replacement of the production CLI/TTY gate.
func menuUpdatePinned(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, method string, eligible bool, execute func([]string, io.Writer, io.Writer) int) int {
	menuScreen(out, "Update / independently pinned source")
	if method == "--local" {
		menuField(out, "Method", "Verified local file")
		menuProse(out, "Transfer the official architecture-matched local-install.sh unchanged to a private root-owned /root/stl directory.")
	} else {
		menuField(out, "Method", "Trusted HTTPS mirror")
		menuProse(out, "Use the exact https://HOST[:PORT]/install.sh prepared on a trusted device. The destination never contacts GitHub or falls back to another origin.")
	}
	menuProse(out, "The SHA256 must come from the independently trusted publisher/download or mirror-preparation device, never from the untrusted destination mirror.")
	if !eligible {
		menuNotice(out, "INFO", "Interactive update requires the installed /usr/local/bin/stl running as root in a real terminal.")
		menuPrintOfflineUpdate(out)
		return 0
	}
	label := "Full official local-installer path (/root/stl/EXACT_FILENAME)"
	if method == "--mirror" {
		label = "Trusted HTTPS mirror URL (https://HOST/install.sh)"
	}
	fmt.Fprintf(out, "%s (Enter cancels): ", label)
	// A complete Linux path or real DNS mirror hostname may exceed the
	// short menu-choice limit. The validated source still cannot exceed
	// the platform path bound, and the selected updater revalidates it.
	source, err := readMenuAnswerBounded(reader, unix.PathMax)
	if err != nil || source == "" || source == "0" || strings.EqualFold(source, "q") {
		menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
		return 0
	}
	fmt.Fprint(out, "Independent SHA256 (64 lowercase hex; Enter cancels): ")
	digest, err := readMenuAnswer(reader)
	if err != nil || digest == "" || digest == "0" || strings.EqualFold(digest, "q") {
		menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
		return 0
	}
	args := []string{method, source, "--sha256", digest}
	request, err := parseVerifiedUpdate(args)
	if err != nil {
		menuNotice(out, "WARNING", "Source, CPU/filename or independent SHA256 is invalid. No file was opened or update started.")
		menuField(out, "Reason", "pinned_update_input_invalid")
		menuField(out, "NEXT ACTION", "Use the exact official /root/stl file or HTTPS mirror install.sh URL and a separately verified 64-character lowercase digest.")
		return 0
	}
	menuSection(out, "Review / before privileged update")
	menuField(out, "Method", request.kind)
	menuField(out, "Source", request.source)
	menuField(out, "Independent SHA256", request.digest)
	menuNotice(out, "WARNING", "UPDATE can replace the installed binary and may use selected signed APT packages. Back up protected State and credentials; do not interrupt package transactions.")
	menuProse(out, "The source has NOT yet been authenticated. After confirmation the existing CLI privately snapshots and verifies the whole file BEFORE running the canonical Update. No trust source is saved.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Cannot obtain a fresh terminal confirmation. Nothing changed.")
		return 2
	}
	fmt.Fprintf(out, "Type %s to verify and update (Enter cancels): ", menuActionToken(out, "UPDATE"))
	answer, err := readMenuAnswer(reader)
	if err != nil || answer != "UPDATE" {
		menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
		return 0
	}
	// After a confirmed attempt, even a failed installer may have changed
	// package/binary state. Never continue the stale in-memory Engine/menu.
	if code := execute(args, out, errOut); code != 0 {
		menuNotice(out, "FAILED", "Verified Update did not complete. Inspect version, install-record, dpkg --audit and retained recovery before retrying.")
		return menuUpdatedExecutable
	}
	menuNotice(out, "OK", "Verified Update completed. Restart STL and verify saved Links separately.")
	return menuUpdatedExecutable
}

func menuUpdateOfficial(input io.Reader, reader *bufio.Reader, out, errOut io.Writer, options *runtimeOptions) int {
	menuScreen(out, "Update / choose official release")
	menuField(out, "Installed", safeMenuText(version.Version))
	var releases []menuOfficialRelease
	ctx, cancel, lookupErr := menuReleaseLookupContext()
	if lookupErr == nil {
		releases, lookupErr = menuPublicReleases(ctx, options)
		cancel()
	}
	if lookupErr != nil {
		reason, next := menuReleaseLookupGuidance(lookupErr)
		menuNotice(out, "WARNING", "Cannot verify the official release list right now. No update was started.")
		menuField(out, "Reason", reason)
		menuField(out, "NEXT ACTION", next)
		menuField(out, "Official releases", "https://github.com/ach1992/simple-tun-link/releases")
		menuField(out, "Offline alternative", "Choose o below for separately verified Mirror/Local Update; GitHub is not required for those explicit methods.")
	} else {
		menuSection(out, "Latest complete public releases")
		for i, release := range releases {
			kind := "Stable"
			if release.Prerelease {
				kind = "Pre-release"
			}
			if menuReleaseImmutable(release) {
				kind += " / immutable"
				switch {
				case release.TagName == version.Version:
					kind += " / installed"
				case menuForwardMenuUpgrade(version.Version, release):
					kind += " / upgrade"
				case !release.Prerelease && menuStablePatchDowngrade(version.Version, release.TagName):
					kind += " / downgrade (requires empty State)"
				default:
					kind += " / check compatibility"
				}
			} else {
				kind += " / manual only"
			}
			menuOption(out, strconv.Itoa(i+1), release.TagName, kind)
		}
	}
	menuOption(out, "m", "Exact tag guidance", "Manual release verification")
	menuOption(out, "o", "Offline / HTTPS mirror Update", "Show safe local and mirror paths")
	menuOption(out, "0", "Back", "No changes")
	fmt.Fprint(out, "Release number, m or o (Enter cancels): ")
	choice, err := readMenuAnswer(reader)
	if errors.Is(err, io.EOF) || (err == nil && (choice == "" || choice == "0" || strings.EqualFold(choice, "q"))) {
		menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
		return 0
	}
	if err != nil {
		menuNotice(out, "WARNING", "Invalid selection; no update started.")
		return 2
	}
	if strings.EqualFold(choice, "o") {
		menuPrintOfflineUpdate(out)
		return 0
	}
	selected, official := "", false
	var selectedRelease menuOfficialRelease
	if n, e := strconv.Atoi(choice); e == nil && n >= 1 && n <= len(releases) {
		selectedRelease = releases[n-1]
		selected, official = selectedRelease.TagName, true
	} else if choice == "m" || menuReleaseTag.MatchString(choice) {
		if choice == "m" {
			fmt.Fprint(out, "Exact tag (Enter cancels): ")
			selected, err = readMenuAnswer(reader)
			if err != nil || selected == "" {
				menuNotice(out, "INFO", "Update cancelled. Nothing changed.")
				return 0
			}
		} else {
			selected = choice
		}
	}
	if !menuReleaseTag.MatchString(selected) {
		fmt.Fprintln(errOut, "Invalid release tag; no update attempted.")
		return 2
	}
	menuSection(out, "Selected release / before changing anything")
	menuField(out, "Version", selected)
	menuField(out, "Source", "https://github.com/ach1992/simple-tun-link/releases/tag/"+selected)
	if selected == version.Version {
		menuNotice(out, "INFO", "This release is already installed. No update needed.")
		return 0
	}
	if !official {
		// Exact manual entry is a selector, NOT permission to trust an
		// arbitrary tag. Validate the exact official API release and its
		// complete artifact set; offline/test catalogues never auto-adopt it.
		for _, listed := range releases {
			if listed.TagName == selected {
				selectedRelease, official = listed, true
				break
			}
		}
		if !official && (options == nil || options.menuReleases == nil) {
			ctx, stop, err := menuReleaseLookupContext()
			if err == nil {
				exact, lookupErr := fetchMenuReleaseTag(ctx, selected)
				stop()
				if lookupErr == nil {
					selectedRelease, official = exact, true
				}
			}
		}
		if !official {
			menuNotice(out, "WARNING", "Manually entered tag was NOT verified as a complete official immutable release. Nothing changed.")
			menuPrintManualUpdate(out, selected)
			return 0
		}
	}
	downgrade := !selectedRelease.Prerelease && menuStablePatchDowngrade(version.Version, selectedRelease.TagName)
	if !menuForwardMenuUpgrade(version.Version, selectedRelease) && !downgrade {
		menuNotice(out, "WARNING", "This release is not a verified compatible same-line upgrade/downgrade; no installer started.")
		menuField(out, "Reason", "release_version_contract_unsupported")
		menuField(out, "NEXT ACTION", "Choose another verified Stable from the list; switching major/minor or older unknown State readers requires a compatibility review.")
		return 0
	}
	if !menuReleaseImmutable(selectedRelease) {
		menuNotice(out, "WARNING", "GitHub release immutability is false or unverified. Automatic root update is disabled.")
		menuPrintManualUpdate(out, selected)
		return 0
	}
	if !menuCanUpdateNow(input, out) {
		menuNotice(out, "INFO", "Automatic update requires a real terminal, root and installer-owned /usr/local/bin/stl.")
		menuPrintManualUpdate(out, selected)
		return 0
	}
	token := "UPDATE"
	if downgrade {
		token = "DOWNGRADE"
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		err := inspectDowngradeReady(ctx, state.DefaultRoot,
			linux.SystemdPersistence{Runner: linux.ExecRunner{}}, trustedStatePath)
		stop()
		if err != nil {
			reason, next := uninstallGateGuidance(err)
			menuNotice(out, "WARNING", "Downgrade requires canonical empty State (including no historical receipts), no pending operations and no STL restore unit. No change started.")
			menuField(out, "Reason", reason)
			menuField(out, "NEXT ACTION", next)
			return 0
		}
		menuNotice(out, "INFO", "The current Engine will preserve or safely convert an EMPTY State for the older verified schema under its maintenance lock.")
	}
	menuNotice(out, "WARNING", "The selected version replaces the installed binary. Back up State and protected credentials first; active Links must be quiesced.")
	if err := clearQueuedMenuConfirmation(input, reader); err != nil {
		menuNotice(out, "WARNING", "Cannot obtain a fresh terminal confirmation; nothing changed.")
		return 2
	}
	fmt.Fprintf(out, "Type %s to run the canonical installer (Enter cancels): ", menuActionToken(out, token))
	confirm, err := readMenuAnswer(reader)
	if err != nil || confirm != token {
		menuNotice(out, "INFO", "Update cancelled. No installer started.")
		return 0
	}
	updateCtx, stop := context.WithTimeout(context.Background(), 30*time.Minute)
	defer stop()
	if err := menuRunCanonicalUpdate(updateCtx, selectedRelease, out, errOut); err != nil {
		menuNotice(out, "FAILED", "Canonical installer did not confirm completion. Inspect installed identity/recovery before retrying.")
		menuField(out, "Reason", menuUpdateFailureCategory(err))
		menuField(out, "NEXT ACTION", "Inspect the detailed installer error shown above, then check official release reachability, stl version --json, installed ownership and retained recovery before retrying.")
		// The executable might have been partially replaced or rolled back.
		// Never resume the old in-memory menu after any install attempt.
		return menuUpdatedExecutable
	}
	menuNotice(out, "OK", "Version change complete. Exit this process and reopen STL to use the selected executable.")
	return menuUpdatedExecutable
}
