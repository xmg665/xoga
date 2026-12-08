package protocol

import (
	"crypto/md5"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// legacyAuthWindow is the accepted clock offset for legacy MD5 AuthIDs. V2Ray-style
// legacy clients randomize their timestamp by up to ±30 seconds; matching AEAD's ±120s
// window covers real-world client clock drift while remaining cheap in the shared noscan ring.
const (
	legacyAuthWindow = 120
	legacyWindowSize = 2*legacyAuthWindow + 1 // 241 per-second buckets
)

// hmacMD5Stamp computes HMAC-MD5(key=uuid, msg=stamp) purely on the stack with
// zero heap allocations, replacing per-user `hmac.New(md5.New, ...)` allocations.
func hmacMD5Stamp(key [16]byte, stamp [8]byte) [16]byte {
	var innerBuf [64 + 8]byte
	for i := 0; i < 16; i++ {
		innerBuf[i] = key[i] ^ 0x36
	}
	for i := 16; i < 64; i++ {
		innerBuf[i] = 0x36
	}
	copy(innerBuf[64:], stamp[:])
	inner := md5.Sum(innerBuf[:])

	var outerBuf [64 + 16]byte
	for i := 0; i < 16; i++ {
		outerBuf[i] = key[i] ^ 0x5c
	}
	for i := 16; i < 64; i++ {
		outerBuf[i] = 0x5c
	}
	copy(outerBuf[64:], inner[:])
	return md5.Sum(outerBuf[:])
}

// The legacy AuthID index is a ring of 241 per-second open-addressing tables. Each slot is one
// pointer-free uint64: the low 40 bits of the AuthID (fingerprint) and the 24-bit uuid slot + 1.
// Compared to one big Go map this needs ~8 bytes per (user, second) at <=75% load instead of
// ~40 bytes, never needs GC scanning, and sliding the window just recycles one table.
const (
	legacyFPBits  = 40
	legacyFPMask  = 1<<legacyFPBits - 1
	legacyMaxUUID = 1<<(64-legacyFPBits) - 2
)

type legacyUUIDSlot struct {
	uuid   [16]byte
	refs   uint32
	active bool
}

type legacySecTable struct {
	ts    int64
	valid bool
	n     int
	slots []uint64 // 0 = empty
}

type legacyActiveUUID struct {
	idx  uint32
	uuid [16]byte
}

func legacyFP(tag [16]byte) uint64 { return binary.LittleEndian.Uint64(tag[:8]) & legacyFPMask }

func legacyTableSize(n int) int {
	size := 64
	for size*3 < n*4 { // keep load <= 75%
		size <<= 1
	}
	return size
}

func (t *legacySecTable) reset(capUsers int) {
	size := legacyTableSize(capUsers)
	if cap(t.slots) >= size && cap(t.slots) <= 4*size {
		t.slots = t.slots[:cap(t.slots)]
		clear(t.slots)
	} else {
		t.slots = make([]uint64, size)
	}
	t.n = 0
}

func (t *legacySecTable) insert(fp uint64, uIdx uint32) {
	if len(t.slots) == 0 || (t.n+1)*4 > len(t.slots)*3 {
		t.grow()
	}
	v := fp | uint64(uIdx+1)<<legacyFPBits
	mask := uint64(len(t.slots) - 1)
	for i := fp & mask; ; i = (i + 1) & mask {
		if t.slots[i] == 0 {
			t.slots[i] = v
			t.n++
			return
		}
		if t.slots[i] == v {
			return
		}
	}
}

func (t *legacySecTable) grow() {
	old := t.slots
	t.slots = make([]uint64, legacyTableSize(max(t.n+1, len(old))))
	t.n = 0
	mask := uint64(len(t.slots) - 1)
	for _, v := range old {
		if v == 0 {
			continue
		}
		for i := (v & legacyFPMask) & mask; ; i = (i + 1) & mask {
			if t.slots[i] == 0 {
				t.slots[i] = v
				t.n++
				break
			}
		}
	}
}

// remove deletes the entry with backward-shift deletion (keeps probe chains intact).
func (t *legacySecTable) remove(fp uint64, uIdx uint32) {
	if len(t.slots) == 0 {
		return
	}
	v := fp | uint64(uIdx+1)<<legacyFPBits
	mask := uint64(len(t.slots) - 1)
	i := fp & mask
	for {
		if t.slots[i] == 0 {
			return
		}
		if t.slots[i] == v {
			break
		}
		i = (i + 1) & mask
	}
	t.n--
	for {
		t.slots[i] = 0
		j := i
		for {
			j = (j + 1) & mask
			if t.slots[j] == 0 {
				return
			}
			home := (t.slots[j] & legacyFPMask) & mask
			// Move slots[j] into the hole at i unless its home lies cyclically in (i, j].
			if (j > i && (home <= i || home > j)) || (j < i && home <= i && home > j) {
				t.slots[i] = t.slots[j]
				i = j
				break
			}
		}
	}
}

// legacyRing stores a sliding 241-second window of HMAC-MD5 AuthIDs (see legacySecTable),
// with full 128-bit verification on lookup.
type legacyRing struct {
	mu sync.RWMutex

	hasWindow bool
	winStart  int64
	winEnd    int64
	uuidGen   uint64

	uuids     []legacyUUIDSlot
	freeUUIDs []uint32
	uuidToIdx map[[16]byte]uint32
	tables    [legacyWindowSize]legacySecTable

	// Scratch for off-lock 1-second tick computation (only used by the ticker, under tickMu).
	tickMu    sync.Mutex
	tickUUIDs []legacyActiveUUID
	spare     []legacySecTable
}

func bucketSlot(ts int64) int {
	s := int(ts % legacyWindowSize)
	if s < 0 {
		s += legacyWindowSize
	}
	return s
}

func (r *legacyRing) ensureInitLocked() {
	if r.uuidToIdx == nil {
		r.uuidToIdx = make(map[[16]byte]uint32)
	}
}

func (r *legacyRing) reset() {
	r.tickMu.Lock()
	defer r.tickMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hasWindow = false
	r.winStart = 0
	r.winEnd = 0
	r.uuidGen++
	r.uuids = nil
	r.freeUUIDs = nil
	r.uuidToIdx = nil
	for i := range r.tables {
		r.tables[i] = legacySecTable{}
	}
	r.spare = nil
}

func (r *legacyRing) fillTable(t *legacySecTable, ts int64, uuids []legacyActiveUUID) {
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(ts))
	t.reset(len(uuids))
	for _, u := range uuids {
		t.insert(legacyFP(hmacMD5Stamp(u.uuid, stamp)), u.idx)
	}
	t.ts = ts
	t.valid = true
}

func (r *legacyRing) activeUUIDsLocked(dst []legacyActiveUUID) []legacyActiveUUID {
	dst = dst[:0]
	for i := range r.uuids {
		if r.uuids[i].active {
			dst = append(dst, legacyActiveUUID{idx: uint32(i), uuid: r.uuids[i].uuid})
		}
	}
	return dst
}

func (r *legacyRing) populateSecondLocked(ts int64) {
	t := &r.tables[bucketSlot(ts)]
	if t.valid && t.ts == ts {
		return
	}
	r.tickUUIDs = r.activeUUIDsLocked(r.tickUUIDs)
	r.fillTable(t, ts, r.tickUUIDs)
}

func (r *legacyRing) rebuildAllLocked(now int64) {
	r.ensureInitLocked()
	for i := range r.tables {
		r.tables[i].valid = false
	}
	r.winStart = now - legacyAuthWindow
	r.winEnd = now + legacyAuthWindow
	r.hasWindow = true
	r.tickUUIDs = r.activeUUIDsLocked(r.tickUUIDs)
	for ts := r.winStart; ts <= r.winEnd; ts++ {
		r.fillTable(&r.tables[bucketSlot(ts)], ts, r.tickUUIDs)
	}
}

func (r *legacyRing) addUUID(uuid [16]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addUUIDLocked(uuid)
}

func (r *legacyRing) addUUIDLocked(uuid [16]byte) {
	r.ensureInitLocked()
	if uIdx, ok := r.uuidToIdx[uuid]; ok {
		r.uuids[uIdx].refs++
		return
	}
	var uIdx uint32
	if n := len(r.freeUUIDs); n > 0 {
		uIdx = r.freeUUIDs[n-1]
		r.freeUUIDs = r.freeUUIDs[:n-1]
		r.uuids[uIdx] = legacyUUIDSlot{uuid: uuid, refs: 1, active: true}
	} else {
		if len(r.uuids) >= legacyMaxUUID {
			return
		}
		uIdx = uint32(len(r.uuids))
		r.uuids = append(r.uuids, legacyUUIDSlot{uuid: uuid, refs: 1, active: true})
	}
	r.uuidToIdx[uuid] = uIdx
	r.uuidGen++

	if r.hasWindow {
		var stamp [8]byte
		for ts := r.winStart; ts <= r.winEnd; ts++ {
			t := &r.tables[bucketSlot(ts)]
			if !t.valid || t.ts != ts {
				continue
			}
			binary.BigEndian.PutUint64(stamp[:], uint64(ts))
			t.insert(legacyFP(hmacMD5Stamp(uuid, stamp)), uIdx)
		}
	}
}

func (r *legacyRing) removeUUIDLocked(uuid [16]byte) {
	uIdx, ok := r.uuidToIdx[uuid]
	if !ok {
		return
	}
	if r.uuids[uIdx].refs > 1 {
		r.uuids[uIdx].refs--
		return
	}
	delete(r.uuidToIdx, uuid)
	r.uuids[uIdx].refs = 0
	r.uuids[uIdx].active = false
	r.freeUUIDs = append(r.freeUUIDs, uIdx)
	r.uuidGen++

	if r.hasWindow {
		var stamp [8]byte
		for ts := r.winStart; ts <= r.winEnd; ts++ {
			t := &r.tables[bucketSlot(ts)]
			if !t.valid || t.ts != ts {
				continue
			}
			binary.BigEndian.PutUint64(stamp[:], uint64(ts))
			t.remove(legacyFP(hmacMD5Stamp(uuid, stamp)), uIdx)
		}
	}
}

func (r *legacyRing) applyUUIDDiff(added, removed [][16]byte) {
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range removed {
		r.removeUUIDLocked(id)
	}
	for _, id := range added {
		r.addUUIDLocked(id)
	}
}

// advance slides the active window to [now-120, now+120]. For normal small forward slides
// (typically +1 second per tick), HMAC-MD5 computation runs outside the write lock.
func (r *legacyRing) advance(now int64) {
	r.advanceIfOpen(now, nil)
}

func (r *legacyRing) advanceIfOpen(now int64, stopCh <-chan struct{}) {
	newStart := now - legacyAuthWindow
	newEnd := now + legacyAuthWindow

	r.tickMu.Lock()
	defer r.tickMu.Unlock()
	if stopCh != nil {
		select {
		case <-stopCh:
			return
		default:
		}
	}

	r.mu.RLock()
	if r.hasWindow && r.winStart == newStart && r.winEnd == newEnd {
		r.mu.RUnlock()
		return
	}
	canOffLock := r.hasWindow && newEnd > r.winEnd && newEnd-r.winEnd <= 5 &&
		newStart <= r.winEnd && len(r.uuidToIdx) > 0
	var snapGen uint64
	var oldEnd int64
	if canOffLock {
		snapGen = r.uuidGen
		oldEnd = r.winEnd
		r.tickUUIDs = r.activeUUIDsLocked(r.tickUUIDs)
	}
	r.mu.RUnlock()

	// Build the new seconds' tables outside r.mu so lookups stay unblocked.
	var built []legacySecTable
	if canOffLock {
		for ts := oldEnd + 1; ts <= newEnd; ts++ {
			var t legacySecTable
			if n := len(r.spare); n > 0 {
				t = r.spare[n-1]
				r.spare = r.spare[:n-1]
			}
			r.fillTable(&t, ts, r.tickUUIDs)
			built = append(built, t)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureInitLocked()

	if !r.hasWindow || newStart > r.winEnd || newEnd < r.winStart {
		r.rebuildAllLocked(now)
		return
	}
	if len(built) > 0 && r.uuidGen == snapGen {
		for _, t := range built {
			slot := bucketSlot(t.ts)
			old := r.tables[slot]
			r.tables[slot] = t
			if old.slots != nil && len(r.spare) < 8 {
				old.valid = false
				r.spare = append(r.spare, old)
			}
		}
	} else {
		for _, t := range built {
			if t.slots != nil && len(r.spare) < 8 {
				t.valid = false
				r.spare = append(r.spare, t)
			}
		}
	}
	for ts := newStart; ts <= newEnd; ts++ {
		r.populateSecondLocked(ts)
	}
	for i := range r.tables {
		if r.tables[i].valid && (r.tables[i].ts < newStart || r.tables[i].ts > newEnd) {
			r.tables[i].valid = false
		}
	}
	r.winStart = newStart
	r.winEnd = newEnd
}

// lookup finds authID's candidates in the per-second tables, checks per-node membership in
// idx.VMessByUUID, and confirms the full 128-bit HMAC-MD5 digest outside the lock.
func (r *legacyRing) lookup(idx *UserIndex, authID [16]byte) (*VMessUserEntry, [8]byte, bool) {
	var stamp [8]byte
	if idx == nil || len(idx.VMessByUUID) == 0 {
		return nil, stamp, false
	}
	fp := legacyFP(authID)

	type cand struct {
		uuid [16]byte
		ts   int64
	}
	var candBuf [4]cand
	cands := candBuf[:0]

	r.mu.RLock()
	if r.hasWindow {
		for ts := r.winStart; ts <= r.winEnd; ts++ {
			t := &r.tables[bucketSlot(ts)]
			if !t.valid || t.ts != ts || len(t.slots) == 0 {
				continue
			}
			mask := uint64(len(t.slots) - 1)
			for i := fp & mask; ; i = (i + 1) & mask {
				v := t.slots[i]
				if v == 0 {
					break
				}
				if v&legacyFPMask != fp {
					continue
				}
				uIdx := int(v>>legacyFPBits) - 1
				if uIdx >= 0 && uIdx < len(r.uuids) && r.uuids[uIdx].active {
					cands = append(cands, cand{uuid: r.uuids[uIdx].uuid, ts: ts})
				}
			}
		}
	}
	r.mu.RUnlock()

	for _, c := range cands {
		uIdx, inNode := idx.VMessByUUID[c.uuid]
		if !inNode || uIdx < 0 || uIdx >= len(idx.VMessUsers) {
			continue
		}
		var st [8]byte
		binary.BigEndian.PutUint64(st[:], uint64(c.ts))
		if hmacMD5Stamp(c.uuid, st) == authID {
			return &idx.VMessUsers[uIdx], st, true
		}
	}
	return nil, stamp, false
}

func (r *legacyRing) windowBounds() (int64, int64, bool) {
	r.mu.RLock()
	ok := r.hasWindow
	ws, we := r.winStart, r.winEnd
	r.mu.RUnlock()
	return ws, we, ok
}

func (r *legacyRing) windowBoundsForUUID(uuid [16]byte) (int64, int64, bool) {
	r.mu.RLock()
	ok := r.hasWindow
	if ok {
		_, ok = r.uuidToIdx[uuid]
	}
	ws, we := r.winStart, r.winEnd
	r.mu.RUnlock()
	return ws, we, ok
}

type sharedLegacyNode struct {
	current   func() *UserIndex
	lastIdx   *UserIndex
	syncedIdx *atomic.Pointer[UserIndex]
	uuids     map[[16]byte]struct{}
}

// sharedLegacyManager maintains a single process-wide pointer-free legacyAuthRing
// shared across all VMess nodes in the process, deduplicating overlapping user UUIDs
// and running a single 1-second ticker goroutine instead of one per node.
type sharedLegacyManager struct {
	mu      sync.Mutex
	nextID  uint64
	nodes   map[uint64]*sharedLegacyNode
	ring    legacyRing
	stopCh  chan struct{}
	running bool
}

var globalLegacyAuth sharedLegacyManager

func diffIndexUUIDs(oldSet map[[16]byte]struct{}, idx *UserIndex) (added, removed [][16]byte) {
	if idx == nil || len(idx.VMessUsers) == 0 {
		if len(oldSet) == 0 {
			return nil, nil
		}
		removed = make([][16]byte, 0, len(oldSet))
		for id := range oldSet {
			removed = append(removed, id)
		}
		clear(oldSet)
		return nil, removed
	}
	for i := range idx.VMessUsers {
		id := idx.VMessUsers[i].User.UUIDBytes
		if _, ok := oldSet[id]; !ok {
			oldSet[id] = struct{}{}
			added = append(added, id)
		}
	}
	if len(idx.VMessByUUID) > 0 {
		if len(oldSet) > len(idx.VMessByUUID) {
			for id := range oldSet {
				if _, ok := idx.VMessByUUID[id]; !ok {
					delete(oldSet, id)
					removed = append(removed, id)
				}
			}
		}
	} else {
		curSet := make(map[[16]byte]struct{}, len(idx.VMessUsers))
		for i := range idx.VMessUsers {
			curSet[idx.VMessUsers[i].User.UUIDBytes] = struct{}{}
		}
		if len(oldSet) > len(curSet) {
			for id := range oldSet {
				if _, ok := curSet[id]; !ok {
					delete(oldSet, id)
					removed = append(removed, id)
				}
			}
		}
	}
	return added, removed
}

func (m *sharedLegacyManager) register(current func() *UserIndex) uint64 {
	return m.registerWithSync(current, nil)
}

func (m *sharedLegacyManager) registerWithSync(current func() *UserIndex, syncedIdx *atomic.Pointer[UserIndex]) uint64 {
	m.mu.Lock()
	if m.nodes == nil {
		m.nodes = make(map[uint64]*sharedLegacyNode)
	}
	m.nextID++
	id := m.nextID
	node := &sharedLegacyNode{
		current:   current,
		syncedIdx: syncedIdx,
		uuids:     make(map[[16]byte]struct{}),
	}
	m.nodes[id] = node

	var idx *UserIndex
	if current != nil {
		idx = current()
	}
	added, removed := diffIndexUUIDs(node.uuids, idx)
	node.lastIdx = idx
	m.ring.applyUUIDDiff(added, removed)
	if node.syncedIdx != nil {
		node.syncedIdx.Store(idx)
	}

	var startTickerCh chan struct{}
	if !m.running {
		m.ring.advance(time.Now().Unix())
		startTickerCh = make(chan struct{})
		m.stopCh = startTickerCh
		m.running = true
	}
	m.mu.Unlock()

	if startTickerCh != nil {
		go m.runTicker(startTickerCh)
	}
	return id
}

func (m *sharedLegacyManager) syncNode(id uint64, idx *UserIndex) {
	if id == 0 {
		return
	}
	m.mu.Lock()
	node := m.nodes[id]
	if node == nil || node.lastIdx == idx {
		m.mu.Unlock()
		return
	}
	added, removed := diffIndexUUIDs(node.uuids, idx)
	node.lastIdx = idx
	m.ring.applyUUIDDiff(added, removed)
	if node.syncedIdx != nil {
		node.syncedIdx.Store(idx)
	}
	m.mu.Unlock()
}

func (m *sharedLegacyManager) unregister(id uint64) {
	if id == 0 {
		return
	}
	m.mu.Lock()
	node := m.nodes[id]
	if node != nil {
		delete(m.nodes, id)
		if len(node.uuids) > 0 {
			removed := make([][16]byte, 0, len(node.uuids))
			for uid := range node.uuids {
				removed = append(removed, uid)
			}
			m.ring.applyUUIDDiff(nil, removed)
		}
	}
	if len(m.nodes) == 0 && m.running {
		close(m.stopCh)
		m.stopCh = nil
		m.running = false
		m.ring.reset()
	}
	m.mu.Unlock()
}

func (m *sharedLegacyManager) runTicker(stopCh chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			m.mu.Lock()
			if !m.running || m.stopCh != stopCh {
				m.mu.Unlock()
				return
			}
			for _, node := range m.nodes {
				if node.current == nil {
					continue
				}
				idx := node.current()
				if idx == node.lastIdx {
					continue
				}
				added, removed := diffIndexUUIDs(node.uuids, idx)
				node.lastIdx = idx
				m.ring.applyUUIDDiff(added, removed)
				if node.syncedIdx != nil {
					node.syncedIdx.Store(idx)
				}
			}
			m.mu.Unlock()
			m.ring.advanceIfOpen(time.Now().Unix(), stopCh)
		}
	}
}

// legacyAuthCache implements Soga-compatible `vmess auth mode: auto`: it accepts
// primary-UUID legacy MD5 AuthIDs for every VMess user, alongside AEAD.
// When started via start(), all Server instances share a single process-wide
// pointer-free ring while verifying per-node membership in O(1) against UserIndex.
type legacyAuthCache struct {
	mu        sync.Mutex
	started   atomic.Bool
	syncedIdx atomic.Pointer[UserIndex]
	nodeID    uint64
	current   func() *UserIndex

	// Standalone local ring used only when refresh() is invoked directly without start() (e.g. unit tests).
	local        *legacyRing
	localLastIdx atomic.Pointer[UserIndex]
	localUUIDs   map[[16]byte]struct{}
}

// refresh brings a standalone ring up to date for `idx` at time `now` (used by deterministic unit tests).
func (c *legacyAuthCache) refresh(idx *UserIndex, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.local == nil {
		c.local = &legacyRing{}
		c.localUUIDs = make(map[[16]byte]struct{})
	}
	if c.localLastIdx.Load() != idx {
		added, removed := diffIndexUUIDs(c.localUUIDs, idx)
		c.localLastIdx.Store(idx)
		c.local.applyUUIDDiff(added, removed)
	}
	if idx == nil {
		return
	}
	c.local.advance(now)
}

// sync incrementally updates this node's registered UUIDs in the shared cache when users change.
func (c *legacyAuthCache) sync(idx *UserIndex) {
	if !c.started.Load() {
		return
	}
	c.mu.Lock()
	id := c.nodeID
	c.mu.Unlock()
	if id != 0 {
		globalLegacyAuth.syncNode(id, idx)
	}
}

// lookupIn returns the matching user belonging to `idx` and the 8-byte timestamp used by the legacy header IV.
func (c *legacyAuthCache) lookupIn(idx *UserIndex, authID [16]byte) (*VMessUserEntry, [8]byte, bool) {
	if c.started.Load() {
		return globalLegacyAuth.ring.lookup(idx, authID)
	}
	c.mu.Lock()
	local := c.local
	c.mu.Unlock()
	if local == nil {
		return nil, [8]byte{}, false
	}
	return local.lookup(idx, authID)
}

// lookup returns the matching user and the 8-byte timestamp used by the legacy header IV.
func (c *legacyAuthCache) lookup(authID [16]byte) (*VMessUserEntry, [8]byte, bool) {
	if c.started.Load() {
		c.mu.Lock()
		curFn := c.current
		c.mu.Unlock()
		var idx *UserIndex
		if curFn != nil {
			idx = curFn()
		}
		return globalLegacyAuth.ring.lookup(idx, authID)
	}
	return c.lookupIn(c.localLastIdx.Load(), authID)
}

// syncedWindowBounds reports the currently indexed [winStart, winEnd] range when this cache
// is already synchronized with idx, allowing readLegacyVMessHeader to skip redundant n=0 scans.
func (c *legacyAuthCache) syncedWindowBounds(idx *UserIndex) (int64, int64, bool) {
	if c.started.Load() {
		if c.syncedIdx.Load() != idx {
			return 0, 0, false
		}
		return globalLegacyAuth.ring.windowBounds()
	}
	c.mu.Lock()
	local := c.local
	lastIdx := c.localLastIdx.Load()
	c.mu.Unlock()
	if local == nil || lastIdx != idx {
		return 0, 0, false
	}
	return local.windowBounds()
}

// windowBoundsForUUID reports the indexed [winStart, winEnd] range if uuid is present in the active ring.
func (c *legacyAuthCache) windowBoundsForUUID(idx *UserIndex, uuid [16]byte) (int64, int64, bool) {
	if c.started.Load() {
		return globalLegacyAuth.ring.windowBoundsForUUID(uuid)
	}
	c.mu.Lock()
	local := c.local
	lastIdx := c.localLastIdx.Load()
	c.mu.Unlock()
	if local == nil || lastIdx != idx {
		return 0, 0, false
	}
	return local.windowBoundsForUUID(uuid)
}

// start attaches this server to the process-wide shared legacy auth ring.
func (c *legacyAuthCache) start(current func() *UserIndex) {
	c.mu.Lock()
	if c.started.Load() {
		c.mu.Unlock()
		return
	}
	c.current = current
	c.nodeID = globalLegacyAuth.registerWithSync(current, &c.syncedIdx)
	c.started.Store(true)
	c.mu.Unlock()
}

func (c *legacyAuthCache) close() {
	c.mu.Lock()
	id := c.nodeID
	wasStarted := c.started.Swap(false)
	c.nodeID = 0
	c.current = nil
	c.syncedIdx.Store(nil)
	c.mu.Unlock()
	if wasStarted && id != 0 {
		globalLegacyAuth.unregister(id)
	}
}
