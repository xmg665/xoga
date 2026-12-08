package protocol

import (
	"math/rand/v2"
	"testing"
)

// Randomized check of the open-addressing table against a reference set, including
// backward-shift deletions, growth and wrap-around probe chains.
func TestLegacySecTableMatchesReference(t *testing.T) {
	var tbl legacySecTable
	tbl.reset(8)
	type key struct {
		fp  uint64
		idx uint32
	}
	ref := map[key]bool{}
	rng := rand.New(rand.NewPCG(1, 2))
	present := func(k key) bool {
		mask := uint64(len(tbl.slots) - 1)
		v := k.fp | uint64(k.idx+1)<<legacyFPBits
		for i := k.fp & mask; ; i = (i + 1) & mask {
			if tbl.slots[i] == 0 {
				return false
			}
			if tbl.slots[i] == v {
				return true
			}
		}
	}
	var keys []key
	for step := 0; step < 30000; step++ {
		if len(keys) == 0 || rng.IntN(3) != 0 {
			// Small fingerprint space forces collisions and long chains.
			k := key{fp: rng.Uint64N(512) | rng.Uint64N(4)<<30, idx: rng.Uint32N(64)}
			tbl.insert(k.fp, k.idx)
			if !ref[k] {
				ref[k] = true
				keys = append(keys, k)
			}
		} else {
			i := rng.IntN(len(keys))
			k := keys[i]
			keys[i] = keys[len(keys)-1]
			keys = keys[:len(keys)-1]
			tbl.remove(k.fp, k.idx)
			delete(ref, k)
		}
		if step%997 == 0 {
			if tbl.n != len(ref) {
				t.Fatalf("step %d: n=%d want %d", step, tbl.n, len(ref))
			}
			for k := range ref {
				if !present(k) {
					t.Fatalf("step %d: lost %+v", step, k)
				}
			}
		}
	}
}
