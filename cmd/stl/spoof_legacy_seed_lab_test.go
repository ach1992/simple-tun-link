//go:build stl_e2e_lab && linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ach1992/simple-tun-link/internal/app"
	"github.com/ach1992/simple-tun-link/internal/backend"
	spoofbackend "github.com/ach1992/simple-tun-link/internal/backend/spoof"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/maintenance"
	"github.com/ach1992/simple-tun-link/internal/spoofhost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

// This test is compiled unchanged against immutable v0.1.40 by the existing
// hosted queue fixture. It uses that version's actual Engine and State
// writer, then hands only the named disposable originals to the candidate.
func TestSpoofLegacyProviderSeedLab(t *testing.T) {
	if os.Getenv("STL_SPOOF_LEGACY_SEED") != "1" {
		t.Skip("historical fixture seed only")
	}
	root := os.Getenv("STL_SPOOF_MANAGED_QUEUE_LAB")
	if os.Geteuid() != 0 || os.Getenv("GITHUB_ACTIONS") != "true" ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_REPOSITORY") != "ach1992/simple-tun-link" ||
		os.Getenv("GITHUB_EVENT_NAME") != "pull_request" || filepath.Dir(root) != "/var/lib" ||
		!strings.HasPrefix(filepath.Base(root), "stl-spoof-local.") || filepath.Clean(root) != root || state.SchemaVersion != 11 {
		t.Fatal("requires exact historical source and disposable hosted PR fixture")
	}
	var event struct {
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		PullRequest struct {
			Head struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"head"`
			Base struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
		} `json:"pull_request"`
	}
	raw, err := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH"))
	if err != nil || json.Unmarshal(raw, &event) != nil || event.Repository.FullName != "ach1992/simple-tun-link" ||
		event.PullRequest.Head.Repo.FullName != event.Repository.FullName || event.PullRequest.Base.Repo.FullName != event.Repository.FullName {
		t.Fatal("requires actual same-repository PR event")
	}
	source := filepath.Join(root, "no-sources.txt")
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Fatal("legacy seed must have no outgoing Source inventory")
	}
	if _, err = os.Lstat(filepath.Join(state.DefaultRoot, "state.json")); !os.IsNotExist(err) {
		t.Fatal("legacy seed requires vacant fixture State")
	}
	executable := filepath.Join(root, "bin", "stl")
	host, err := spoofhost.New(state.DefaultRoot, executable)
	if err != nil {
		t.Fatal(err)
	}
	impl, err := spoofbackend.New(host)
	if err != nil {
		t.Fatal(err)
	}
	gate := maintenance.Gate{Directory: filepath.Join(root, "maintenance"), Canonical: executable}
	opts := &runtimeOptions{stateRoot: state.DefaultRoot, backends: []backend.Backend{impl}, spoofRetirementHost: host,
		configureEngine: func(e *app.Engine) { e.SetMaintenanceGuard(gate) }}
	engine, err := buildRuntimeEngine(*opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for i, raw := range []string{os.Getenv("STL_SPOOF_SEED_A"), os.Getenv("STL_SPOOF_SEED_B")} {
		id := domain.LinkID(raw)
		if id.Validate() != nil {
			t.Fatal("invalid seed identity")
		}
		mtu := domain.MTUPolicy{Mode: domain.MTUAuto}
		if i == 1 {
			mtu = domain.MTUPolicy{Mode: domain.MTUManual, Bytes: 1320}
		}
		link := seedSpoofLocalLink(t, ctx, engine, id, source, i+1, mtu, nil)
		t.Cleanup(func() {
			if t.Failed() {
				c, stop := context.WithTimeout(context.Background(), 15*time.Second)
				defer stop()
				_, _ = host.Stop(c, link)
			}
		})
		if i == 0 {
			if _, err := engine.SetTXQueue(ctx, id, domain.TXQueuePolicy{Managed: true, Packets: 257}, app.ActivationRequest{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Log("SPOOF_LEGACY_V11_ENGINE_SEEDED=PASS")
}

func seedSpoofLocalLink(t *testing.T, ctx context.Context, engine *app.Engine, id domain.LinkID, source string, n int, mtu domain.MTUPolicy, configure func(*domain.Link)) domain.Link {
	t.Helper()
	var err error
	var private, bootstrap [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(bootstrap[:]); err != nil {
		t.Fatal(err)
	}
	material, err := spoofhost.NewMaterial(id, "creator", private, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := material.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := material.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	l := domain.Link{ID: id, Backend: domain.BackendSpoof, Encapsulation: domain.EncapUDP,
		Underlay:  domain.Underlay{Local: netip.MustParseAddr("198.51.100.21"), Peer: netip.MustParseAddr("198.51.100.22")},
		Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix(fmt.Sprintf("10.245.%d.1/32", 220+n)), Peer: netip.MustParsePrefix(fmt.Sprintf("10.245.%d.2/32", 220+n))},
		Spoof: domain.SpoofOptions{Role: "creator", OuterProtocol: "udp", SourceFile: source, ListenPort: uint16(48200 + n), PeerPort: uint16(48300 + n),
			LocalPublicKey: base64.RawURLEncoding.EncodeToString(pub[:]), MaterialSHA256: digest, PrivateMTU: mtu}}
	if configure != nil {
		configure(&l)
	}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err = engine.EnsureWithSpoofProvision(ctx, l, func() error {
		got, err := spoofhost.StageMaterial(state.DefaultRoot, material)
		if err != nil || got != digest {
			return fmt.Errorf("fixture original material staging failed: %w", err)
		}
		return spoofhost.StageConfig(state.DefaultRoot, l)
	})
	if err != nil {
		t.Fatalf("real original provision: %v", err)
	}
	return l
}
