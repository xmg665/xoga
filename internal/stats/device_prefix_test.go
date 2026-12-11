package stats

import (
	"net/netip"
	"testing"

	"github.com/xmg665/xoga/internal/config"
)

func TestDeviceLimitIPv6PrefixMerging(t *testing.T) {
	cfg := config.Default()
	cfg.DeviceLimitEnable = true
	cfg.IPLimitPrefixV6 = 64
	NewTracker(cfg)
	defer func() { ipLimitPrefixV4.Store(32); ipLimitPrefixV6.Store(128) }()

	u := NewUserEntry(1, "pass", 0, 1, 0, false)
	a := netip.MustParseAddr("2001:db8:1:2::aaaa")
	b := netip.MustParseAddr("2001:db8:1:2:ffff::1") // same /64: same phone, new privacy address
	c := netip.MustParseAddr("2001:db8:9:9::1")      // different /64: second device
	if err := u.checkAndTouchIP(a, 60, nil); err != nil {
		t.Fatal(err)
	}
	if err := u.checkAndTouchIP(b, 60, nil); err != nil {
		t.Fatalf("same /64 counted as a new device: %v", err)
	}
	if err := u.checkAndTouchIP(c, 60, nil); err == nil {
		t.Fatal("a second /64 must exceed device limit 1")
	}
	if got := u.SnapshotAliveIPs(60); len(got) != 1 || got[0] != "2001:db8:1:2::" {
		t.Fatalf("alive IPs %v", got)
	}
}
