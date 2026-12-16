package protocol

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/scandetect"
	"github.com/xmg665/xoga/internal/stats"
)

func TestScanDetectBlocksAndKicks(t *testing.T) {
	cfg := config.Default()
	cfg.ForceCloseSSL = true
	tracker := stats.NewTracker(cfg)
	users, _, _, _ := tracker.ReconcileUsers([]stats.SyncUserSpec{{ID: 31, UUIDOrPass: "scan-user", RemainBytes: -1}})
	spec := &panel.NodeSpec{Protocol: "trojan", ListenIP: "127.0.0.1", ServerPort: freeLocalPortNet(t, "tcp")}
	srv, err := NewServer(cfg, spec, tracker, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	det := scandetect.New(scandetect.Config{Enable: true, MinNodes: 1, MaxCV: 0.6}, nil)
	det.SetKick(func(uid int) { tracker.KickUser(uid) })
	srv.SetScanDetector(det)
	user := users[0]

	// a live connection that must be kicked once the ban lands
	live, peer := net.Pipe()
	defer peer.Close()
	id, err := user.AcquireSession(netip.MustParseAddr("127.0.0.1"), 60, nil, live)
	if err != nil {
		t.Fatal(err)
	}
	defer user.ReleaseSession(id)

	visit := func(host string) error {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		var dialErr error
		srv.connectStreamNoAcquire(a, user, "127.0.0.1", 1, []byte("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), func(err error) { dialErr = err })
		return dialErr
	}
	_ = visit("www.google.com")
	_ = visit("www.youtube.com")
	deadline := time.Now().Add(3 * time.Second)
	for !det.Banned(31) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !det.Banned(31) {
		t.Fatal("not banned")
	}
	if err := visit("example.com"); err == nil || !strings.Contains(err.Error(), "scan detection") {
		t.Fatalf("banned user not blocked: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("live connection not kicked")
	}
}
