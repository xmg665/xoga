package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (a addrConn) RemoteAddr() net.Addr { return a.remote }

func TestInvalidAccessBan(t *testing.T) {
	cfg := config.Default()
	cfg.InvalidAccessEnable = true
	cfg.InvalidAccessCount = 3
	s := &Server{cfg: cfg}
	bad := addrConn{remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 5555}}
	other := addrConn{remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 5555}}
	local := addrConn{remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5555}}
	for i := 0; i < 2; i++ {
		s.noteAuthFailure(bad)
	}
	if s.isBanned(bad) {
		t.Fatal("banned before reaching the threshold")
	}
	s.noteAuthFailure(bad)
	if !s.isBanned(bad) || s.isBanned(other) {
		t.Fatalf("ban state wrong: bad=%v other=%v", s.isBanned(bad), s.isBanned(other))
	}
	for i := 0; i < 10; i++ {
		s.noteAuthFailure(local)
	}
	if s.isBanned(local) {
		t.Fatal("loopback peers must never be banned")
	}
	cfg.InvalidAccessEnable = false
	if s.isBanned(bad) {
		t.Fatal("disabled feature must not ban")
	}
}

func TestParallelFind(t *testing.T) {
	for _, n := range []int{0, 1, 100, 5000} {
		for _, target := range []int{-1, 0, n / 2, n - 1} {
			if target >= n {
				continue
			}
			got := parallelFind(n, 4, func(i int) bool { return i == target })
			if got != target {
				t.Fatalf("n=%d target=%d got=%d", n, target, got)
			}
		}
	}
}

// Classic Shadowsocks with many users authenticates the right user via the parallel key search.
func TestSSClassicManyUsersParallelAuth(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	cfg := config.Default()
	cfg.ForceCloseSSL = true
	cfg.SSDecryptConcurrency = 4
	tr := stats.NewTracker(cfg)
	specs := make([]stats.SyncUserSpec, 3000)
	for i := range specs {
		specs[i] = stats.SyncUserSpec{ID: i + 1, UUIDOrPass: "ss-user-pass-" + strconv.Itoa(i)}
	}
	users, _, _, _ := tr.ReconcileUsers(specs)
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "shadowsocks", Cipher: "aes-128-gcm", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher("shadowsocks", "aes-128-gcm", users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	for _, uid := range []int{1, 1500, 2999} {
		cs, _ := parseSSCipher("aes-128-gcm")
		mk := evpBytesToKey("ss-user-pass-"+strconv.Itoa(uid), 16)
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		var sk [32]byte
		deriveSSSubkey(cs, mk, salt, sk[:16])
		a, _ := cs.makeAEAD(sk[:16])
		msg := []byte("parallel-ss-" + strconv.Itoa(uid))
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], echoPort)
		plain := append(append(append([]byte{1}, net.ParseIP(echoHost).To4()...), pb[:]...), msg...)
		var n [12]byte
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(plain)))
		wire := a.Seal(append([]byte{}, salt...), n[:], l[:], nil)
		n[0] = 1
		wire = a.Seal(wire, n[:], plain, nil)

		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write(wire)
		resp := make([]byte, 16+2+16+len(msg)+16)
		if _, err := io.ReadFull(c, resp); err != nil {
			t.Fatalf("user %d: no echo: %v", uid, err)
		}
		c.Close()
		var rsk [32]byte
		deriveSSSubkey(cs, mk, resp[:16], rsk[:16])
		ra, _ := cs.makeAEAD(rsk[:16])
		var rn [12]byte
		if _, err := ra.Open(nil, rn[:], resp[16:34], nil); err != nil {
			t.Fatalf("user %d: response not encrypted with this user's key", uid)
		}
		rn[0] = 1
		got, err := ra.Open(nil, rn[:], resp[34:], nil)
		if err != nil || string(got) != string(msg) {
			t.Fatalf("user %d: echo %q err %v", uid, got, err)
		}
	}
}

func TestHy2MasqueradeReverseProxy(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "real site "+r.URL.Path)
	}))
	defer site.Close()
	cfg := config.Default()
	cfg.Hy2Masquerade = site.URL
	s := &Server{cfg: cfg}
	rec := httptest.NewRecorder()
	s.hy2Masquerade(rec, httptest.NewRequest(http.MethodGet, "https://node.example/about", nil))
	if rec.Body.String() != "real site /about" {
		t.Fatalf("masquerade body %q", rec.Body.String())
	}
	s2 := &Server{cfg: config.Default()}
	rec = httptest.NewRecorder()
	s2.hy2Masquerade(rec, httptest.NewRequest(http.MethodGet, "https://node.example/", nil))
	if rec.Code != http.StatusNotFound || rec.Header().Get("Server") != "nginx" {
		t.Fatalf("default masquerade: %d %q", rec.Code, rec.Header().Get("Server"))
	}
}

func TestAutoOutIPBindsInboundLocalIP(t *testing.T) {
	var localIP net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if pn, ok := a.(*net.IPNet); ok && pn.IP.To4() != nil && !pn.IP.IsLoopback() {
			localIP = pn.IP.To4()
			break
		}
	}
	if localIP == nil {
		t.Skip("no non-loopback IPv4 interface")
	}
	cfg := config.Default()
	cfg.AutoOutIP = true
	s := &Server{cfg: cfg}
	route := s.applyAutoOutIP(acl.OutboundTarget{Action: acl.ActionDirect}, &net.TCPAddr{IP: localIP, Port: 443})
	if len(route.Outbounds) != 1 || route.Outbounds[0].ListenIPv4 != localIP.String() || !route.Outbounds[0].SoftBind {
		t.Fatalf("route not bound: %+v", route.Outbounds)
	}
	// Not a local address (e.g. PROXY-protocol destination of a relay): left alone.
	route = s.applyAutoOutIP(acl.OutboundTarget{Action: acl.ActionDirect}, &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 443})
	if len(route.Outbounds) != 0 {
		t.Fatal("bound to a non-local IP")
	}
	// Explicit routes win.
	explicit := acl.OutboundTarget{Action: acl.ActionDirect, Outbounds: []acl.OutboundNode{{Type: "direct", ListenIPv4: "127.0.0.1"}}}
	if got := s.applyAutoOutIP(explicit, &net.TCPAddr{IP: localIP}); got.Outbounds[0].ListenIPv4 != "127.0.0.1" {
		t.Fatal("explicit route overridden")
	}
	cfg.AutoOutIP = false
	if got := s.applyAutoOutIP(acl.OutboundTarget{Action: acl.ActionDirect}, &net.TCPAddr{IP: localIP}); len(got.Outbounds) != 0 {
		t.Fatal("applied while disabled")
	}
}
