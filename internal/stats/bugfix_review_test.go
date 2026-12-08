package stats

import (
	"net/netip"
	"testing"

	"github.com/xmg665/xoga/internal/config"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

const testUUID = "11111111-1111-1111-1111-111111111111"

// Same IP already listed by the panel alive list must not count as an extra device.
func TestDeviceLimitSameIPInRemoteAliveList(t *testing.T) {
	u := NewUserEntry(1, testUUID, 0, 1, 0, false)
	u.SetRemoteAliveIPs([]string{"1.2.3.4"})
	if err := u.checkAndTouchIP(netip.MustParseAddr("1.2.3.4"), 60, nil); err != nil {
		t.Fatalf("same IP rejected: %v", err)
	}
	// A genuinely different second device must still be rejected.
	u2 := NewUserEntry(2, testUUID, 0, 1, 0, false)
	u2.SetRemoteAliveIPs([]string{"1.2.3.4"})
	if err := u2.checkAndTouchIP(netip.MustParseAddr("5.6.7.8"), 60, nil); err != ErrIPLimit {
		t.Fatalf("second device should be rejected, got %v", err)
	}
}

// An IP with an open long-lived session must stay alive past the TTL and keep being reported.
func TestLiveSessionIPNotExpired(t *testing.T) {
	u := NewUserEntry(1, testUUID, 0, 1, 0, false)
	ip := netip.MustParseAddr("1.2.3.4")
	cid, err := u.AcquireSession(ip, 30, nil, nopCloser{})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the connection being open far longer than the TTL.
	u.ipMu.Lock()
	u.activeIPs[ip] -= 3600
	u.ipMu.Unlock()

	if got := u.SnapshotAliveIPs(30); len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("live IP not reported: %v", got)
	}
	// Same device opens another connection while panel also lists it -> allowed.
	u.SetRemoteAliveIPs([]string{"1.2.3.4"})
	cid2, err := u.AcquireSession(ip, 30, nil, nopCloser{})
	if err != nil {
		t.Fatalf("second conn from same device rejected: %v", err)
	}
	// Another device is still rejected (limit 1).
	if _, err := u.AcquireSession(netip.MustParseAddr("9.9.9.9"), 30, nil, nopCloser{}); err != ErrIPLimit {
		t.Fatalf("expected ErrIPLimit, got %v", err)
	}
	u.ReleaseSession(cid)
	u.ReleaseSession(cid2)
	u.ipMu.RLock()
	defer u.ipMu.RUnlock()
	if len(u.liveIPs) != 0 || len(u.connIPs) != 0 {
		t.Fatalf("live IP tracking leaked: %v %v", u.liveIPs, u.connIPs)
	}
	if _, ok := u.activeIPs[ip]; !ok {
		t.Fatalf("IP should remain for one TTL after last close")
	}
}

func TestMuxAndUDPSessionsTrackLiveIP(t *testing.T) {
	u := NewUserEntry(1, testUUID, 0, 0, 0, false)
	ip := netip.MustParseAddr("2001:db8::1")
	m, err := u.AcquireMuxSession(ip, 30, nil, nopCloser{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := u.AcquireUDPSession(ip, 30, nil, nopCloser{})
	if err != nil {
		t.Fatal(err)
	}
	u.ipMu.RLock()
	n := u.liveIPs[ip]
	u.ipMu.RUnlock()
	if n != 2 {
		t.Fatalf("want 2 live sessions, got %d", n)
	}
	u.ReleaseMuxSession(m)
	u.ReleaseUDPSession(d)
	u.ipMu.RLock()
	defer u.ipMu.RUnlock()
	if len(u.liveIPs) != 0 {
		t.Fatalf("leaked: %v", u.liveIPs)
	}
}

// Dynamic penalty must never raise a user above their own plan speed.
func TestDynamicPenaltyNeverRaisesSpeed(t *testing.T) {
	cfg := config.Default()
	cfg.DyLimitEnable = true
	cfg.DyLimitTriggerTime = 1
	cfg.DyLimitTriggerSpeed = 1 // 125000 B/s
	cfg.DyLimitSpeed = 30       // 3.75 MB/s
	tr := NewTracker(cfg)
	_, _, _, _ = tr.ReconcileUsers([]SyncUserSpec{{ID: 1, UUIDOrPass: testUUID, SpeedLimit: 250000}}) // 2 Mbps plan
	u := tr.users[1]
	u.winBytes.Store(200000)
	tr.TickDynamicSpeedLimit()
	if u.throttledUntil.Load() == 0 {
		t.Fatal("penalty should trigger")
	}
	if got := u.Limiter.BytesPerSec(); got != 250000 {
		t.Fatalf("penalty raised plan speed: got %d want 250000", got)
	}
	// Unlimited plan gets the configured penalty speed.
	if got := penaltyBps(0, 3750000); got != 3750000 {
		t.Fatalf("got %d", got)
	}
	// Plan lowered during a penalty -> lower plan speed applies immediately.
	u2 := NewUserEntry(2, testUUID, 0, 0, 0, false)
	u2.throttledUntil.Store(1 << 40)
	u2.Limiter.SetBytesPerSec(3750000)
	u2.UpdateLimits(125000, 0, 0, false)
	if got := u2.Limiter.BytesPerSec(); got != 125000 {
		t.Fatalf("got %d want 125000", got)
	}
}

// Bytes counted on a kicked entry after it was replaced/removed must still be reported.
func TestRetiredEntryLateBytesHarvested(t *testing.T) {
	tr := NewTracker(config.Default())
	tr.ReconcileUsers([]SyncUserSpec{{ID: 7, UUIDOrPass: testUUID}})
	old := tr.users[7]
	cid, err := old.AcquireSession(netip.Addr{}, 30, nil, nopCloser{})
	if err != nil {
		t.Fatal(err)
	}
	// Credential rotation replaces the entry; the old connection is kicked but still flushing.
	tr.ReconcileUsers([]SyncUserSpec{{ID: 7, UUIDOrPass: "22222222-2222-2222-2222-222222222222"}})
	old.AddDownload(1000)
	old.ReleaseSession(cid)

	var got int64
	for _, d := range tr.HarvestTraffic(0) {
		if d.UserID == 7 {
			got += d.Download
		}
	}
	if got != 1000 {
		t.Fatalf("late bytes lost: got %d want 1000", got)
	}
	tr.retiredMu.Lock()
	left := len(tr.retiredUsers)
	tr.retiredMu.Unlock()
	if left != 0 {
		t.Fatalf("closed retired entry not dropped: %d", left)
	}

	// Removal from panel behaves the same.
	cur := tr.users[7]
	cid, _ = cur.AcquireSession(netip.Addr{}, 30, nil, nopCloser{})
	tr.ReconcileUsers(nil)
	cur.AddUpload(500)
	b1 := tr.HarvestTraffic(0) // still open -> kept
	cur.AddUpload(300)
	cur.ReleaseSession(cid)
	b2 := tr.HarvestTraffic(0)
	var up int64
	for _, d := range append(b1, b2...) {
		up += d.Upload
	}
	if up != 800 {
		t.Fatalf("removed user late bytes: got %d want 800", up)
	}
}
