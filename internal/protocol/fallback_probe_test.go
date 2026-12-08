package protocol

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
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

func TestFallbackRulesRouteBySNIALPNAndPath(t *testing.T) {
	backend := func(name string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, name)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	bySNI, byALPN, byPath, def := backend("sni"), backend("alpn"), backend("path"), backend("default")

	cfg := config.Default()
	cfg.CertMode = "self"
	cfg.FallbackAddr = def
	cfg.FallbackRules = config.ParseFallbackRules("sni:blog.example.com=" + bySNI + "; alpn:h2=" + byALPN + ";path:/api=" + byPath)
	if len(cfg.FallbackRules) != 3 {
		t.Fatalf("parsed rules: %+v", cfg.FallbackRules)
	}
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "trojan-pass"}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "trojan", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", TLSMode: 1, ServerName: "localhost"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher("trojan", "", users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	for _, tc := range []struct {
		sni, path string
		alpn      []string
		want      string
	}{
		{"blog.example.com", "/", nil, "sni"},
		{"other.example.com", "/", []string{"h2"}, "alpn"},
		{"other.example.com", "/api/v1", []string{"http/1.1"}, "path"},
		{"other.example.com", "/", []string{"http/1.1"}, "default"},
	} {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{ServerName: tc.sni, NextProtos: tc.alpn, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, "GET "+tc.path+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		body, _ := io.ReadAll(resp.Body)
		c.Close()
		if string(body) != tc.want {
			t.Fatalf("sni=%s path=%s alpn=%v -> %q, want %q", tc.sni, tc.path, tc.alpn, body, tc.want)
		}
	}
}

// ws transport: wrong path or (with ws_check_host) wrong Host goes to the fallback website;
// a correct upgrade still works.
func TestWSRejectGoesToFallback(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fallback "+r.Host+" "+r.URL.Path)
	}))
	defer web.Close()

	cfg := config.Default()
	cfg.ForceCloseSSL = true
	cfg.FallbackAddr = strings.TrimPrefix(web.URL, "http://")
	cfg.WSCheckHost = true
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "trojan-pass"}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "trojan", ListenIP: "127.0.0.1", ServerPort: port, Network: "ws", WSPath: "/ws", WSHost: "cdn.example.com, alt.example.com"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher("trojan", "", users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	do := func(path, host string, upgrade bool) (*http.Response, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n"
		if upgrade {
			req += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
		} else {
			req += "Connection: close\r\n"
		}
		_, _ = io.WriteString(c, req+"\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s %s: %v", path, host, err)
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, ""
		}
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	if _, body := do("/other", "cdn.example.com", false); body != "fallback cdn.example.com /other" {
		t.Fatalf("path mismatch: got %q", body)
	}
	if _, body := do("/ws", "evil.example.org", true); body != "fallback evil.example.org /ws" {
		t.Fatalf("host mismatch: got %q", body)
	}
	for _, h := range []string{"cdn.example.com", "ALT.example.com:443"} {
		if resp, _ := do("/ws", h, true); resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("host %s: want 101, got %d", h, resp.StatusCode)
		}
	}
}
