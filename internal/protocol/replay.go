package protocol

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	replayWindowSecs = 250 // >241s VMess [-120,+120] timestamp window with safety margin
	replayShards     = 32
	// Per shard and generation; 32 shards * 16384 = 524,288 handshakes per 250 s (~2,000/s)
	// before a shard rotates early. Worst case ~8 MiB per filter; idle nodes use ~256 KiB.
	replayMaxPerShard = 1 << 14
	replayMinSlots    = 1 << 9
)

// replayFilter detects replayed VMess AuthIDs and Shadowsocks salts. It stores an exact 64-bit
// fingerprint of every token in two rotating generations (each token is remembered for
// 250-500 s), sharded to keep lock contention low. Unlike the fixed-size Bloom filter it
// replaces, its false-positive rate stays ~n/2^64 at any connection rate, so busy nodes never
// reject legitimate handshakes as "replays".
type replayFilter struct {
	base   atomic.Int64
	shards [replayShards]replayShard
}

type replayShard struct {
	mu        sync.Mutex
	epoch     int64
	cur, prev replaySet
	_         [24]byte // keep shards on separate cache lines
}

type replaySet struct {
	slots []uint64 // open addressing, 0 = empty
	n     int
}

func (s *replaySet) has(h uint64) bool {
	if len(s.slots) == 0 {
		return false
	}
	mask := uint64(len(s.slots) - 1)
	for i := h & mask; ; i = (i + 1) & mask {
		switch s.slots[i] {
		case 0:
			return false
		case h:
			return true
		}
	}
}

func (s *replaySet) insert(h uint64) {
	if len(s.slots) == 0 || (s.n+1)*4 > len(s.slots)*3 {
		old := s.slots
		size := max(replayMinSlots, len(old)*2)
		s.slots = make([]uint64, size)
		s.n = 0
		for _, v := range old {
			if v != 0 {
				s.insertNoGrow(v)
			}
		}
	}
	s.insertNoGrow(h)
}

func (s *replaySet) insertNoGrow(h uint64) {
	mask := uint64(len(s.slots) - 1)
	for i := h & mask; ; i = (i + 1) & mask {
		if s.slots[i] == 0 {
			s.slots[i] = h
			s.n++
			return
		}
		if s.slots[i] == h {
			return
		}
	}
}

// reset empties the set, releasing its memory if it is far larger than recent use.
func (s *replaySet) reset(recent int) {
	if len(s.slots) > replayMinSlots && len(s.slots) > 4*recent*4/3 {
		s.slots = nil
	} else {
		clear(s.slots)
	}
	s.n = 0
}

func (sh *replayShard) rotate() {
	recent := sh.cur.n
	sh.prev, sh.cur = sh.cur, sh.prev
	sh.cur.reset(recent)
}

// CheckAndMark records a >=16-byte handshake token (AuthID or stream salt) and returns true
// if it was already observed within the replay window. Must only be called AFTER
// cryptographic user authentication succeeds so unauthenticated probes cannot pollute the filter.
func (f *replayFilter) CheckAndMark(token []byte) bool {
	if len(token) < 16 {
		return false
	}
	h := splitMix64(binary.LittleEndian.Uint64(token[0:8]) ^ splitMix64(binary.LittleEndian.Uint64(token[8:16])))
	for i := 16; i+8 <= len(token); i += 8 {
		h = splitMix64(h ^ binary.LittleEndian.Uint64(token[i:i+8]))
	}
	if h == 0 {
		h = 0x9e3779b97f4a7c15
	}
	now := time.Now().Unix()
	base := f.base.Load()
	if base == 0 {
		f.base.CompareAndSwap(0, now)
		base = f.base.Load()
	}
	epoch := (now - base) / replayWindowSecs

	sh := &f.shards[h>>(64-5)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if epoch != sh.epoch {
		if epoch == sh.epoch+1 {
			sh.rotate()
		} else {
			sh.prev.reset(0)
			sh.cur.reset(0)
		}
		sh.epoch = epoch
	}
	if sh.cur.has(h) || sh.prev.has(h) {
		return true
	}
	if sh.cur.n >= replayMaxPerShard {
		sh.rotate() // overload: shorten the window rather than grow without bound
	}
	sh.cur.insert(h)
	return false
}

func splitMix64(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
