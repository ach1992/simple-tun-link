package linux

import (
	"context"
	"errors"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

type vacancyFixture struct {
	raw string
	err error
}

func (f vacancyFixture) Run(_ context.Context, binary string, args ...string) (CommandResult, error) {
	if binary != "ip" || len(args) != 3 || args[0] != "-json" || args[1] != "link" || args[2] != "show" {
		return CommandResult{}, errors.New("wrong query")
	}
	return CommandResult{Stdout: []byte(f.raw)}, f.err
}
func TestLocalInterfaceVacancyRequiresFullInventoryAndExactIdentity(t *testing.T) {
	owner := domain.LinkID("lnk_1234567890abcdef1234567890abcdef")
	tag, _ := OwnerTag(owner)
	for _, tc := range []struct {
		name, raw string
		index     int
		vacant    bool
	}{
		{"vacant", `[{"ifindex":1,"ifname":"lo"},{"ifindex":2,"ifname":"eth0"}]`, 77, true},
		{"matching-name", `[{"ifindex":9,"ifname":"stl-test"}]`, 0, false},
		{"other-type-index", `[{"ifindex":77,"ifname":"unrelated"}]`, 77, false},
		{"renamed-owner", `[{"ifindex":99,"ifname":"renamed","ifalias":"` + tag + `"}]`, 0, false},
		{"null", `null`, 77, false},
		{"incomplete", `[{}]`, 77, false},
		{"duplicate", `[{"ifindex":1,"ifname":"lo"},{"ifindex":1,"ifname":"other"}]`, 77, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyLocalInterfaceVacancy(context.Background(), vacancyFixture{raw: tc.raw}, "ip", "stl-test", owner, tc.index)
			if (err == nil) != tc.vacant {
				t.Fatalf("vacancy result %v, want %v", err, tc.vacant)
			}
		})
	}
}
