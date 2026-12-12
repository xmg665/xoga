package protocol

import (
	"bytes"
	"crypto/tls"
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

// A probe that is not a ShadowTLS client must see the real handshake site.
func TestShadowTLSProbeSeesHandshakeServer(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer site.Close()

	cfg := config.Default()
	cfg.ForceCloseSSL = true
	cfg.SSObfs = "shadow_tls"
	cfg.SSShadowTLSPassword = "pw"
	cfg.SSShadowTLSServer = site.Listener.Addr().String()
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "u"}})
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

	d := &net.Dialer{Timeout: 3 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"})
	if err != nil {
		t.Fatalf("probe handshake should succeed against the real site: %v", err)
	}
	defer c.Close()
	got := c.ConnectionState().PeerCertificates[0].Raw
	if !bytes.Equal(got, site.Certificate().Raw) {
		t.Fatal("probe did not get the handshake server's certificate")
	}
}

func TestShadowTLSRequiresServerAndPassword(t *testing.T) {
	cfg := config.Default()
	cfg.SSObfs = "shadow_tls"
	s := &Server{cfg: cfg, spec: &panel.NodeSpec{Protocol: "shadowsocks"}}
	if err := s.initSSPlugin(); err == nil {
		t.Fatal("missing handshake server must fail")
	}
	cfg.SSShadowTLSServer = "www.microsoft.com"
	if err := s.initSSPlugin(); err == nil {
		t.Fatal("v3 without password must fail")
	}
	cfg.SSShadowTLSPassword = "x"
	if err := s.initSSPlugin(); err != nil || s.shadowTLS == nil {
		t.Fatalf("valid config: %v", err)
	}
}

func TestObfsClientHelloParse(t *testing.T) {
	if _, _, err := parseObfsClientHello([]byte{1, 0, 0}); err == nil {
		t.Fatal("short hello must fail")
	}
	if len(obfsServerHello(make([]byte, 32))) != 102 {
		t.Fatal("server hello prefix must be 102 bytes")
	}
	for in, want := range map[string]string{"http": ssObfsHTTP, "TLS": ssObfsTLS, "shadow-tls": ssObfsShadowTLS, "": ""} {
		if got := NormalizeSSObfs(in); got != want {
			t.Fatalf("%q -> %q want %q", in, got, want)
		}
	}
}
