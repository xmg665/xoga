package protocol

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func startProbeServer(t *testing.T, proto, cipher, cred, fallback string) (addr string, closeFn func()) {
	t.Helper()
	cfg := config.Default()
	cfg.ForceCloseSSL = true
	cfg.FallbackAddr = fallback
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: cred}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: proto, ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", Cipher: cipher}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher(proto, cipher, users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), srv.Close
}

// A browser / active prober hitting a Trojan, VLESS or AnyTLS port must get the fallback website.
func TestAuthFailureFallsBackToWebsite(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Fallback", "yes")
		_, _ = io.WriteString(w, "hello from fallback "+r.URL.Path)
	}))
	defer web.Close()
	fbAddr := strings.TrimPrefix(web.URL, "http://")

	for _, tc := range []struct{ proto, cred string }{
		{"trojan", "trojan-pass"},
		{"vless", "b831381d-6324-4d53-ad4f-8cda48b30811"},
		{"anytls", "anytls-pass"},
	} {
		t.Run(tc.proto, func(t *testing.T) {
			addr, stop := startProbeServer(t, tc.proto, "", tc.cred, fbAddr)
			defer stop()
			// Short request (< auth header length) and a long one (> auth header length).
			for _, path := range []string{"/", "/" + strings.Repeat("a", 80)} {
				c, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatalf("%s %s: no fallback response: %v", tc.proto, path, err)
				}
				body, _ := io.ReadAll(resp.Body)
				c.Close()
				if resp.Header.Get("X-Fallback") != "yes" || string(body) != "hello from fallback "+path {
					t.Fatalf("%s: unexpected fallback reply %q", tc.proto, body)
				}
			}
		})
	}
}

// Valid Trojan clients must still work when fallback_addr is set.
func TestTrojanValidClientWithFallbackConfigured(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	addr, stop := startProbeServer(t, "trojan", "", "trojan-pass", "127.0.0.1:1")
	defer stop()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	sum := sha256.Sum224([]byte("trojan-pass"))
	req := hex.EncodeToString(sum[:]) + "\r\n\x01\x01" + string(net.ParseIP(echoHost).To4()) + string([]byte{byte(echoPort >> 8), byte(echoPort)}) + "\r\nping-ok"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 7)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping-ok" {
		t.Fatalf("got %q err %v", got, err)
	}
}

// Without fallback_addr, and for Shadowsocks, a failed handshake must not be closed right away.
func TestAuthFailureIsNotClosedImmediately(t *testing.T) {
	for _, tc := range []struct{ proto, cipher, cred string }{
		{"trojan", "", "trojan-pass"},
		{"shadowsocks", "aes-128-gcm", "ss-pass"},
		{"shadowsocks", "chacha20-ietf-poly1305", "ss-pass"},
		{"shadowsocks", "2022-blake3-aes-128-gcm", "MTIzNDU2Nzg5MDEyMzQ1Ng=="},
	} {
		t.Run(tc.proto+"-"+tc.cipher, func(t *testing.T) {
			addr, stop := startProbeServer(t, tc.proto, tc.cipher, tc.cred, "")
			defer stop()
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, _ = c.Write([]byte(strings.Repeat("\x5a", 200)))
			_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			_, err = c.Read(make([]byte, 16))
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("connection closed right after bad handshake (err=%v); probers can fingerprint this", err)
			}
		})
	}
}
