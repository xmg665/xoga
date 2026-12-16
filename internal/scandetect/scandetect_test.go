package scandetect

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func visitsAt(start int64, gap int64, n int, clean bool) map[int]Visit {
	m := map[int]Visit{}
	for i := 0; i < n; i++ {
		m[100+i] = Visit{First: start + int64(i)*gap, Hits: 3, Other: !clean}
	}
	return m
}

func TestEvaluate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cfg := Config{MinNodes: 10, Window: 6 * time.Hour, MaxCV: 0.6}
	start := now.Add(-3 * time.Hour).Unix()

	if hit, why := Evaluate(cfg, visitsAt(start, 600, 15, true), now); !hit {
		t.Fatal("steady sweep of 15 nodes not caught")
	} else {
		t.Log(why)
	}
	if hit, _ := Evaluate(cfg, visitsAt(now.Unix()-30, 1, 20, true), now); !hit {
		t.Fatal("parallel sweep not caught")
	}
	if hit, _ := Evaluate(cfg, visitsAt(start, 600, 9, true), now); hit {
		t.Fatal("9 nodes should be below min_nodes")
	}
	if hit, _ := Evaluate(cfg, visitsAt(start, 600, 15, false), now); hit {
		t.Fatal("user browsing other sites must not be caught")
	}
	// 15 clean + 3 nodes with other sites: more than 10% noise
	m := visitsAt(start, 600, 15, true)
	for i := 0; i < 3; i++ {
		m[500+i] = Visit{First: start, Hits: 3, Other: true}
	}
	if hit, _ := Evaluate(cfg, m, now); hit {
		t.Fatal("mixed user caught")
	}
	// irregular pace: bursts and long pauses
	irr := map[int]Visit{}
	ts := start
	for i, g := range []int64{5, 5, 5, 4000, 5, 5, 2000, 5, 5, 5, 3000, 5} {
		ts += g
		irr[i] = Visit{First: ts, Hits: 3}
	}
	if hit, _ := Evaluate(cfg, irr, now); hit {
		t.Fatal("irregular pace caught despite max_cv")
	}
	cfg.MaxCV = 0
	if hit, _ := Evaluate(cfg, irr, now); !hit {
		t.Fatal("max_cv=0 should skip the pace check")
	}
	// visits older than the window don't count
	if hit, _ := Evaluate(Config{MinNodes: 10, Window: time.Hour, MaxCV: 0.6}, visitsAt(start, 600, 15, true), now); hit {
		t.Fatal("old visits counted")
	}
}

type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time      { return time.Unix(c.t.Load(), 0) }
func (c *clock) add(d time.Duration) { c.t.Add(int64(d / time.Second)) }

func newTestDetector(t *testing.T, cfg Config, store Store) (*Detector, *clock, *sync.Map) {
	t.Helper()
	cfg.Enable = true
	d := New(cfg, store)
	c := &clock{}
	c.t.Store(1_800_000_000)
	d.now = c.now
	kicked := &sync.Map{}
	d.SetKick(func(uid int) { kicked.Store(uid, true) })
	return d, c, kicked
}

func waitFor(t *testing.T, f func() bool) bool {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func runSweep(d *Detector, c *clock, uid, nodes int, extra string) {
	for n := 1; n <= nodes; n++ {
		d.Observe(uid, n, "www.google.com")
		d.Observe(uid, n, "www.youtube.com")
		d.Observe(uid, n, "142.250.1.1") // bare IPs are ignored
		if extra != "" {
			d.Observe(uid, n, extra)
		}
		time.Sleep(5 * time.Millisecond) // let the async report land in order
		c.add(7 * time.Minute)
	}
}

func TestDetectorBansScanner(t *testing.T) {
	d, c, kicked := newTestDetector(t, Config{MinNodes: 10, MaxCV: 0.6, ExcludeUsers: map[int]bool{77: true}}, nil)
	runSweep(d, c, 42, 12, "")
	if !waitFor(t, func() bool { return d.Banned(42) }) {
		t.Fatal("scanner not banned")
	}
	if _, ok := kicked.Load(42); !ok {
		t.Fatal("scanner not kicked")
	}
	runSweep(d, c, 43, 12, "www.netflix.com")
	runSweep(d, c, 77, 12, "")
	time.Sleep(100 * time.Millisecond)
	if d.Banned(43) {
		t.Fatal("normal user banned")
	}
	if d.Banned(77) {
		t.Fatal("excluded user banned")
	}
	c.add(25 * time.Hour)
	if d.Banned(42) {
		t.Fatal("ban did not expire")
	}
}

// A Clash url-test health check hits gstatic.com/generate_204 on every node at
// a fixed interval while real traffic goes through one node. Not a scanner.
func TestDetectorIgnoresHealthChecks(t *testing.T) {
	d, c, _ := newTestDetector(t, Config{MinNodes: 10, MaxCV: 0.6}, nil)
	d.Observe(50, 1, "www.netflix.com")
	for round := 0; round < 3; round++ {
		for n := 1; n <= 30; n++ {
			d.Observe(50, n, "www.gstatic.com")
		}
		c.add(5 * time.Minute)
	}
	time.Sleep(100 * time.Millisecond)
	if d.Banned(50) {
		t.Fatal("url-test health checks got the user banned")
	}
	if hit, _ := Evaluate(Config{MinNodes: 10}, map[int]Visit{1: {First: c.now().Unix(), Hits: 1}}, c.now()); hit {
		t.Fatal("google-only node counted")
	}
}

func TestParseProbeGroups(t *testing.T) {
	g := ParseProbeGroups(" Google.com, gstatic.com | youtube.com ||")
	if len(g) != 2 || g[0][0] != "google.com" || g[1][0] != "youtube.com" {
		t.Fatalf("%v", g)
	}
}

func TestDetectorLogOnly(t *testing.T) {
	d, c, kicked := newTestDetector(t, Config{MinNodes: 5, LogOnly: true}, nil)
	runSweep(d, c, 9, 8, "")
	time.Sleep(100 * time.Millisecond)
	if d.Banned(9) {
		t.Fatal("log_only banned")
	}
	if _, ok := kicked.Load(9); ok {
		t.Fatal("log_only kicked")
	}
}

// Two processes (two node servers) sharing one Redis.
func TestRedisStoreAcrossServers(t *testing.T) {
	bin, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server not installed")
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cmd := exec.Command(bin, "--port", strconv.Itoa(port), "--save", "", "--appendonly", "no", "--requirepass", "pw")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if !waitFor(t, func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	}) {
		t.Fatal("redis did not start")
	}

	cfg := Config{MinNodes: 10, MaxCV: 0.6}
	a, ca, _ := newTestDetector(t, cfg, &RedisStore{Addr: addr, Password: "pw", DB: 2})
	b, cb, kickedB := newTestDetector(t, cfg, &RedisStore{Addr: addr, Password: "pw", DB: 2})
	// server A hosts odd nodes, server B even nodes; the scanner alternates
	for n := 1; n <= 12; n++ {
		d, other := a, cb
		if n%2 == 0 {
			d = b
		}
		d.Observe(5, n, "www.google.com")
		d.Observe(5, n, "i.ytimg.com")
		time.Sleep(20 * time.Millisecond)
		ca.add(7 * time.Minute)
		other.t.Store(ca.t.Load())
		cb.t.Store(ca.t.Load())
	}
	if !waitFor(t, func() bool { return a.Banned(5) || b.Banned(5) }) {
		t.Fatal("scanner across two servers not banned")
	}
	// the other server learns the ban on its next sync
	a.syncBans()
	b.syncBans()
	if !a.Banned(5) || !b.Banned(5) {
		t.Fatal("ban not shared through redis")
	}
	if _, ok := kickedB.Load(5); !ok {
		t.Fatal("server B did not kick")
	}
	if err := (&RedisStore{Addr: addr, Password: "pw", DB: 2}).Unban(5); err != nil {
		t.Fatal(err)
	}
	bans, _ := (&RedisStore{Addr: addr, Password: "pw", DB: 2}).Bans()
	if _, ok := bans[5]; ok {
		t.Fatal("unban failed")
	}
}
