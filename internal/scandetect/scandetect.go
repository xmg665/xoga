// Package scandetect spots "insider" accounts that sweep an airport's nodes:
// one account reaching most nodes within a few hours, on every node touching
// only probe sites (Google / YouTube), at a steady pace. A hit bans the account
// on every node that shares the store (Redis, or memory inside one process).
package scandetect

import (
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xmg665/xoga/internal/logger"
)

// DefaultProbeGroups are the sites node-check tools hit. A node only counts
// as swept when every group was hit there and nothing else was. Requiring
// YouTube as well as Google keeps Clash url-test health checks
// (gstatic.com/generate_204 on every node) from looking like a sweep.
var DefaultProbeGroups = [][]string{
	{"google.com", "google.com.hk", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com"},
	{"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com"},
}

// ParseProbeGroups parses "a.com,b.com|c.com": groups split by "|".
func ParseProbeGroups(s string) [][]string {
	var out [][]string
	for _, g := range strings.Split(s, "|") {
		var grp []string
		for _, d := range strings.Split(g, ",") {
			if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
				grp = append(grp, d)
			}
		}
		if len(grp) > 0 {
			out = append(out, grp)
		}
	}
	return out
}

type Config struct {
	Enable       bool
	MinNodes     int           // distinct nodes, default 10
	Window       time.Duration // default 6h
	MaxCV        float64       // max coefficient of variation of the gaps between node visits; 0 = skip the pace check
	BanTime      time.Duration // default 24h
	LogOnly      bool          // log hits, do not ban
	ProbeGroups  [][]string    // each group must be hit on a node; max 8 groups
	ExcludeUsers map[int]bool  // e.g. the airport's own monitor accounts
}

func (c *Config) normalize() {
	if c.MinNodes <= 0 {
		c.MinNodes = 10
	}
	if c.Window <= 0 {
		c.Window = 6 * time.Hour
	}
	if c.BanTime <= 0 {
		c.BanTime = 24 * time.Hour
	}
	if len(c.ProbeGroups) == 0 {
		c.ProbeGroups = DefaultProbeGroups
	}
	if len(c.ProbeGroups) > 8 {
		c.ProbeGroups = c.ProbeGroups[:8]
	}
}

// Visit is one node's view of one user inside the window.
type Visit struct {
	First int64 // unix seconds of the first connection seen
	Hits  uint8 // bit i: probe group i was hit
	Other bool  // touched any other site
}

func (v Visit) clean(groups int) bool { return v.Hits == uint8(1<<groups-1) && !v.Other }

// Store shares visits and bans between nodes.
type Store interface {
	// Put stores node's visit for uid and returns every node's visit for uid.
	Put(uid, node int, v Visit, ttl time.Duration) (map[int]Visit, error)
	Ban(uid int, until time.Time) error
	Bans() (map[int]time.Time, error)
}

type key struct{ uid, node int }

type Detector struct {
	cfg   Config
	store Store
	now   func() time.Time

	mu     sync.Mutex
	local  map[key]*Visit
	banned map[int]time.Time
	kick   func(uid int)
	stop   chan struct{}
	evalMu sync.Mutex
	putMu  sync.Mutex
}

func New(cfg Config, store Store) *Detector {
	cfg.normalize()
	if store == nil {
		store = NewMemoryStore()
	}
	return &Detector{cfg: cfg, store: store, now: time.Now, local: map[key]*Visit{}, banned: map[int]time.Time{}, stop: make(chan struct{})}
}

// SetKick sets the callback that closes a banned user's live connections on this process.
func (d *Detector) SetKick(f func(uid int)) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.kick = f
	d.mu.Unlock()
}

// Start begins syncing bans from the store and pruning old visits.
func (d *Detector) Start() {
	if d == nil || !d.cfg.Enable {
		return
	}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			d.syncBans()
			d.prune()
			select {
			case <-d.stop:
				return
			case <-t.C:
			}
		}
	}()
}

func (d *Detector) Close() {
	if d == nil {
		return
	}
	select {
	case <-d.stop:
	default:
		close(d.stop)
	}
}

// Banned reports whether uid is currently banned for scanning.
func (d *Detector) Banned(uid int) bool {
	if d == nil || !d.cfg.Enable {
		return false
	}
	d.mu.Lock()
	until, ok := d.banned[uid]
	d.mu.Unlock()
	return ok && d.now().Before(until)
}

// probeGroup returns the probe group host belongs to, or -1.
func (d *Detector) probeGroup(host string) int {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for i, g := range d.cfg.ProbeGroups {
		for _, p := range g {
			if host == p || strings.HasSuffix(host, "."+p) {
				return i
			}
		}
	}
	return -1
}

// Observe records that uid on node opened a connection to host (a sniffed
// domain when known). It is cheap: the store is only touched when this node's
// view of the user changes, at most twice per window.
func (d *Detector) Observe(uid, node int, host string) {
	if d == nil || !d.cfg.Enable || uid <= 0 || d.cfg.ExcludeUsers[uid] {
		return
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return // a bare IP says nothing about the site
	}
	grp := d.probeGroup(host)
	now := d.now()
	k := key{uid, node}

	d.mu.Lock()
	v := d.local[k]
	if v != nil && now.Unix()-v.First > int64(d.cfg.Window/time.Second) {
		v = nil
	}
	if v == nil {
		v = &Visit{First: now.Unix()}
		d.local[k] = v
	}
	changed := false
	if grp >= 0 && v.Hits&(1<<grp) == 0 {
		v.Hits |= 1 << grp
		changed = true
	}
	if grp < 0 && !v.Other {
		v.Other, changed = true, true
	}
	snap := *v
	d.mu.Unlock()
	if changed {
		go d.report(uid, node, snap)
	}
}

func (d *Detector) report(uid, node int, v Visit) {
	// Reports run concurrently; always send the newest local view so an
	// older snapshot can never overwrite a newer one in the store.
	d.putMu.Lock()
	d.mu.Lock()
	if cur := d.local[key{uid, node}]; cur != nil {
		v = *cur
	}
	d.mu.Unlock()
	visits, err := d.store.Put(uid, node, v, d.cfg.Window)
	d.putMu.Unlock()
	if err != nil {
		logger.Debugf("scandetect: store put user=%d: %v", uid, err)
		return
	}
	if !v.clean(len(d.cfg.ProbeGroups)) {
		return
	}
	d.evalMu.Lock()
	defer d.evalMu.Unlock()
	if d.Banned(uid) {
		return
	}
	hit, reason := Evaluate(d.cfg, visits, d.now())
	if !hit {
		return
	}
	if d.cfg.LogOnly {
		logger.Warnf("[scan-detect] user=%d looks like a node scanner (log only): %s", uid, reason)
		return
	}
	until := d.now().Add(d.cfg.BanTime)
	if err := d.store.Ban(uid, until); err != nil {
		logger.Warnf("scandetect: store ban user=%d: %v", uid, err)
	}
	d.mu.Lock()
	d.banned[uid] = until
	kick := d.kick
	d.mu.Unlock()
	logger.Warnf("[scan-detect] banned user=%d until %s: %s", uid, until.Format("2006-01-02 15:04"), reason)
	if kick != nil {
		kick(uid)
	}
}

// Evaluate applies the rule to one user's visits.
func Evaluate(cfg Config, visits map[int]Visit, now time.Time) (bool, string) {
	cfg.normalize()
	minTs := now.Add(-cfg.Window).Unix()
	var firsts []int64
	dirty := 0
	for _, v := range visits {
		if v.First < minTs {
			continue
		}
		if v.clean(len(cfg.ProbeGroups)) {
			firsts = append(firsts, v.First)
		} else if v.Hits != 0 || v.Other {
			dirty++
		}
	}
	clean := len(firsts)
	if clean < cfg.MinNodes {
		return false, ""
	}
	// "every node only Google/YouTube": allow a little noise (≤10% of nodes)
	if dirty*10 > clean {
		return false, ""
	}
	sort.Slice(firsts, func(i, j int) bool { return firsts[i] < firsts[j] })
	span := firsts[len(firsts)-1] - firsts[0]
	cv := 0.0
	if span > 0 {
		var gaps []float64
		for i := 1; i < len(firsts); i++ {
			gaps = append(gaps, float64(firsts[i]-firsts[i-1]))
		}
		mean := float64(span) / float64(len(gaps))
		var ss float64
		for _, g := range gaps {
			ss += (g - mean) * (g - mean)
		}
		cv = math.Sqrt(ss/float64(len(gaps))) / mean
		// all nodes within a minute is a parallel sweep, as steady as it gets
		if span < 60 {
			cv = 0
		}
	}
	if cfg.MaxCV > 0 && cv > cfg.MaxCV {
		return false, ""
	}
	return true, formatReason(clean, dirty, span, cv)
}

func formatReason(clean, dirty int, span int64, cv float64) string {
	return strings.Join([]string{
		"nodes_probe_only=" + strconv.Itoa(clean),
		"nodes_other=" + strconv.Itoa(dirty),
		"span=" + (time.Duration(span) * time.Second).String(),
		"pace_cv=" + strconv.FormatFloat(cv, 'f', 2, 64),
	}, " ")
}

func (d *Detector) syncBans() {
	bans, err := d.store.Bans()
	if err != nil {
		logger.Debugf("scandetect: load bans: %v", err)
		return
	}
	now := d.now()
	d.mu.Lock()
	var newly []int
	for uid, until := range bans {
		if until.After(now) {
			if _, had := d.banned[uid]; !had {
				newly = append(newly, uid)
			}
			d.banned[uid] = until
		}
	}
	for uid, until := range d.banned {
		if !until.After(now) {
			delete(d.banned, uid)
		}
	}
	kick := d.kick
	d.mu.Unlock()
	if kick != nil {
		for _, uid := range newly {
			kick(uid)
		}
	}
}

func (d *Detector) prune() {
	cut := d.now().Add(-d.cfg.Window).Unix()
	d.mu.Lock()
	for k, v := range d.local {
		if v.First < cut {
			delete(d.local, k)
		}
	}
	d.mu.Unlock()
}

// Config returns the effective settings.
func (d *Detector) Config() Config { return d.cfg }
