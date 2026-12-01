package domain

import "fmt"

// MASQUEMTUTuning separates the immutable MTU in authenticated original
// material from endpoint-local helper creation policy. Zero denotes legacy
// material, whose MTU is derived from Link.MTU. No credential is rewritten.
type MASQUEMTUTuning struct {
	MaterialBytes  int `json:"material_bytes"`
	UnmanagedBytes int `json:"unmanaged_bytes,omitempty"`
}

const (
	MASQUEDefaultMTU = 1280
	// Existing helper config validation bounds, shared by both roles.
	MASQUEMinMTU = 576
	MASQUEMaxMTU = 9000
)

func masquePolicyMTU(p MTUPolicy) int {
	if p.Mode == MTUManual {
		return p.Bytes
	}
	return MASQUEDefaultMTU
}

func (l Link) MASQUEMaterialMTU() int {
	if l.MASQUE.MTUTuning.MaterialBytes != 0 {
		return l.MASQUE.MTUTuning.MaterialBytes
	}
	return masquePolicyMTU(l.MTU)
}

func (l Link) MASQUERuntimeMTU() int {
	if l.MTU.Mode == MTUUnmanagedExplicit && l.MASQUE.MTUTuning.UnmanagedBytes != 0 {
		return l.MASQUE.MTUTuning.UnmanagedBytes
	}
	return masquePolicyMTU(l.MTU)
}

func (l Link) validateMASQUEMTUTuning() error {
	t := l.MASQUE.MTUTuning
	if t == (MASQUEMTUTuning{}) {
		return nil
	}
	valid := func(n int) bool { return n >= MASQUEMinMTU && n <= MASQUEMaxMTU }
	if !valid(t.MaterialBytes) || !valid(l.MASQUERuntimeMTU()) ||
		l.MTU.Mode == MTUUnmanaged ||
		(l.MTU.Mode == MTUUnmanagedExplicit && !valid(t.UnmanagedBytes)) ||
		(l.MTU.Mode != MTUUnmanagedExplicit && t.UnmanagedBytes != 0) {
		return fmt.Errorf("invalid MASQUE local MTU or immutable material MTU")
	}
	return nil
}

// WithLocalMTU is the single selected-policy transition. For an opt-out,
// retain the last configured helper startup size rather than invent a reset.
func (l Link) WithLocalMTU(p MTUPolicy) (Link, error) {
	if err := p.Validate(); err != nil {
		return l, err
	}
	if p.Mode == MTUUnmanaged {
		return l, fmt.Errorf("explicit local MTU policy required")
	}
	if l.Backend == BackendMASQUE && l.MTU != p {
		material, runtime := l.MASQUEMaterialMTU(), l.MASQUERuntimeMTU()
		l.MASQUE.MTUTuning = MASQUEMTUTuning{MaterialBytes: material}
		if p.Mode == MTUUnmanagedExplicit {
			l.MASQUE.MTUTuning.UnmanagedBytes = runtime
		}
	}
	l.MTU = p
	return l, l.Validate()
}

func (l Link) AllowsLocalMTUEditTo(other Link) bool {
	want, err := l.WithLocalMTU(other.MTU)
	return err == nil && want == other
}

// SameMASQUEOriginal compares only the original paired identity, including
// the material digest and its initial config size. Local tuning is not a
// change of peer, authentication, material, or topology.
func (l Link) SameMASQUEOriginal(other Link) bool {
	if l.Backend != BackendMASQUE || other.Backend != BackendMASQUE ||
		l.MASQUEMaterialMTU() != other.MASQUEMaterialMTU() {
		return false
	}
	l.MTU, other.MTU = MTUPolicy{}, MTUPolicy{}
	l.MASQUE.MTUTuning, other.MASQUE.MTUTuning = MASQUEMTUTuning{}, MASQUEMTUTuning{}
	return l.SameExceptTXQueue(other)
}
