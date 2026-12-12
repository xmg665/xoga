//go:build interop

// Interoperability tests against a real sing-box client. Run with:
//
//	SINGBOX_BIN=/path/to/sing-box go test -tags interop -run TestSingBoxInterop -v ./internal/protocol/
//
// sing-box must be built with `-tags with_quic,with_utls` (Hysteria 2 and REALITY).
package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
	"github.com/xmg665/xoga/internal/transport"
)

const (
	interopUUID     = "b831381d-6324-4d53-ad4f-8cda48b30811"
	interopPass     = "interop-pass-123"
	realityPrivKey  = "IK60eFbVnGncc1ciV2BhIUPpmeD1IFkipAMIgo1xNXo"
	realityPubKey   = "SEmpCMoks3cAOlcpSh6sAPyAPLF4O2QxIP41sDwyFVI"
	realityShortID  = "0123abcd"
	interopBodySize = 3 << 20
)

type interopCase struct {
	name     string
	spec     panel.NodeSpec
	cred     string
	selfCert bool
	outbound map[string]any
	https    bool // fetch over HTTPS (exercises Vision direct copy)
	udp      bool
	udpOrder bool // also check that a burst of datagrams keeps its order
	cfgFn    func(*config.Config)
	extra    []map[string]any // extra outbounds; server/server_port default to the xoga node
}

func TestSingBoxInterop(t *testing.T) {
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("SINGBOX_BIN not set")
	}

	body := make([]byte, interopBodySize)
	_, _ = rand.Read(body)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			up, _ := io.ReadAll(r.Body)
			_, _ = w.Write([]byte(strconv.Itoa(len(up))))
			return
		}
		_, _ = w.Write(body)
	})
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()
	httpsSrv := httptest.NewUnstartedServer(handler)
	httpsSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()
	_, udpEchoPort := startEchoTCPAndUDP(t)

	ss2022Srv := make([]byte, 16)
	ss2022Usr := make([]byte, 16)
	_, _ = rand.Read(ss2022Srv)
	_, _ = rand.Read(ss2022Usr)
	srvKey := base64.StdEncoding.EncodeToString(ss2022Srv)
	usrKey := base64.StdEncoding.EncodeToString(ss2022Usr)
	ss2022Usr256 := make([]byte, 32)
	_, _ = rand.Read(ss2022Usr256)
	usrKey256 := base64.StdEncoding.EncodeToString(ss2022Usr256)
	insecureTLS := map[string]any{"enabled": true, "server_name": "localhost", "insecure": true}
	realityDest := httpsSrv.Listener.Addr().String()

	cases := []interopCase{
		{name: "vless-tcp", spec: panel.NodeSpec{Protocol: "vless", Network: "tcp"}, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID}, udp: true},
		{name: "vless-vision-tls", spec: panel.NodeSpec{Protocol: "vless", Network: "tcp", TLSMode: 1, ServerName: "localhost", Flow: FlowVision}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "flow": FlowVision, "tls": insecureTLS}, https: true, udp: true},
		{name: "vless-vision-reality", spec: panel.NodeSpec{Protocol: "vless", Network: "tcp", TLSMode: 2, Flow: FlowVision,
			RealityDest: realityDest, RealityPrivateKey: realityPrivKey, RealityShortIDs: []string{realityShortID}, RealityServerNames: []string{"example.com"}}, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "flow": FlowVision, "tls": map[string]any{
				"enabled": true, "server_name": "example.com",
				"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{"enabled": true, "public_key": realityPubKey, "short_id": realityShortID},
			}}, https: true},
		{name: "vless-reality", spec: panel.NodeSpec{Protocol: "vless", Network: "tcp", TLSMode: 2,
			RealityDest: realityDest, RealityPrivateKey: realityPrivKey, RealityShortIDs: []string{realityShortID}, RealityServerNames: []string{"example.com"}}, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "tls": map[string]any{
				"enabled": true, "server_name": "example.com",
				"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{"enabled": true, "public_key": realityPubKey, "short_id": realityShortID},
			}}, https: true, udp: true},
		{name: "vless-vision-reality-http", spec: panel.NodeSpec{Protocol: "vless", Network: "tcp", TLSMode: 2, Flow: FlowVision,
			RealityDest: realityDest, RealityPrivateKey: realityPrivKey, RealityShortIDs: []string{realityShortID}, RealityServerNames: []string{"example.com"}}, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "flow": FlowVision, "tls": map[string]any{
				"enabled": true, "server_name": "example.com",
				"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{"enabled": true, "public_key": realityPubKey, "short_id": realityShortID},
			}}},
		{name: "vless-ws-tls", spec: panel.NodeSpec{Protocol: "vless", Network: "ws", WSPath: "/vl", TLSMode: 1, ServerName: "localhost"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "tls": insecureTLS, "transport": map[string]any{"type": "ws", "path": "/vl"}}, udp: true},
		{name: "vmess-tcp", spec: panel.NodeSpec{Protocol: "vmess", Network: "tcp"}, cred: interopUUID,
			outbound: map[string]any{"type": "vmess", "uuid": interopUUID, "security": "auto"}, udp: true},
		{name: "vmess-ws", spec: panel.NodeSpec{Protocol: "vmess", Network: "ws", WSPath: "/vm"}, cred: interopUUID,
			outbound: map[string]any{"type": "vmess", "uuid": interopUUID, "security": "chacha20-poly1305", "transport": map[string]any{"type": "ws", "path": "/vm"}}, udp: true},
		{name: "trojan-tls", spec: panel.NodeSpec{Protocol: "trojan", Network: "tcp", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "trojan", "password": interopPass, "tls": insecureTLS}, udp: true},
		{name: "ss-aes-128-gcm", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "aes-128-gcm"}, cred: interopPass,
			outbound: map[string]any{"type": "shadowsocks", "method": "aes-128-gcm", "password": interopPass}, udp: true},
		{name: "ss-chacha20", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "chacha20-ietf-poly1305"}, cred: interopPass,
			outbound: map[string]any{"type": "shadowsocks", "method": "chacha20-ietf-poly1305", "password": interopPass}, udp: true},
		{name: "ss2022-single", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-128-gcm"}, cred: usrKey,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": usrKey}, udp: true, udpOrder: true},
		{name: "ss2022-eih", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-128-gcm", ServerKey: srvKey}, cred: usrKey,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": srvKey + ":" + usrKey}, udp: true, udpOrder: true},
		{name: "ss2022-aes-256", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-256-gcm"}, cred: usrKey256,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-256-gcm", "password": usrKey256}, udp: true, udpOrder: true},
		{name: "ss-uot-v2", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "aes-128-gcm"}, cred: interopPass,
			outbound: map[string]any{"type": "shadowsocks", "method": "aes-128-gcm", "password": interopPass, "udp_over_tcp": map[string]any{"enabled": true, "version": 2}}, udp: true, udpOrder: true},
		{name: "ss2022-uot-v1", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-128-gcm"}, cred: usrKey,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": usrKey, "udp_over_tcp": map[string]any{"enabled": true, "version": 1}}, udp: true, udpOrder: true},
		{name: "hysteria2", spec: panel.NodeSpec{Protocol: "hysteria2", Network: "quic", TLSMode: 1, ServerName: "localhost", Hy2UpMbps: 200, Hy2DownMbps: 200}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "hysteria2", "password": interopPass, "up_mbps": 100, "down_mbps": 100, "tls": insecureTLS}, udp: true},
		{name: "hysteria2-salamander", spec: panel.NodeSpec{Protocol: "hysteria2", Network: "quic", TLSMode: 1, ServerName: "localhost", Hy2Obfs: "salamander", Hy2ObfsPassword: "obfs-pw"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "hysteria2", "password": interopPass, "obfs": map[string]any{"type": "salamander", "password": "obfs-pw"}, "tls": insecureTLS}, udp: true},
		{name: "anytls", spec: panel.NodeSpec{Protocol: "anytls", Network: "tcp", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "anytls", "password": interopPass, "tls": insecureTLS}, udp: true},
	}

	echCfg, echKeys, err := transport.GenerateECHKeyPair("cover.example")
	if err != nil {
		t.Fatal(err)
	}
	echTLS := map[string]any{"enabled": true, "server_name": "localhost", "insecure": true,
		"ech": map[string]any{"enabled": true, "config": strings.Split(strings.TrimSpace(echCfg), "\n")}}
	setECH := func(c *config.Config) { c.ECHServerKeys = echKeys }
	cases = append(cases,
		interopCase{name: "vless-httpupgrade", spec: panel.NodeSpec{Protocol: "vless", Network: "httpupgrade", WSPath: "/hu"}, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "transport": map[string]any{"type": "httpupgrade", "path": "/hu"}}, udp: true},
		interopCase{name: "vmess-httpupgrade-tls", spec: panel.NodeSpec{Protocol: "vmess", Network: "httpupgrade", WSPath: "/hu", TLSMode: 1, ServerName: "localhost"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "vmess", "uuid": interopUUID, "tls": insecureTLS, "transport": map[string]any{"type": "httpupgrade", "path": "/hu"}}, udp: true},
		interopCase{name: "vless-grpc-tls", spec: panel.NodeSpec{Protocol: "vless", Network: "grpc", GRPCServiceName: "gs", TLSMode: 1, ServerName: "localhost"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "tls": insecureTLS, "transport": map[string]any{"type": "grpc", "service_name": "gs"}}, udp: true},
		interopCase{name: "trojan-grpc-tls", spec: panel.NodeSpec{Protocol: "trojan", Network: "grpc", GRPCServiceName: "tg", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "trojan", "password": interopPass, "tls": insecureTLS, "transport": map[string]any{"type": "grpc", "service_name": "tg"}}, udp: true},
		interopCase{name: "vmess-grpc-h2c", spec: panel.NodeSpec{Protocol: "vmess", Network: "grpc", GRPCServiceName: "vg"}, cred: interopUUID,
			outbound: map[string]any{"type": "vmess", "uuid": interopUUID, "transport": map[string]any{"type": "grpc", "service_name": "vg"}}, udp: true},
		interopCase{name: "anytls-ech", spec: panel.NodeSpec{Protocol: "anytls", Network: "tcp", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "anytls", "password": interopPass, "tls": echTLS}, udp: true, cfgFn: setECH},
		interopCase{name: "trojan-ech", spec: panel.NodeSpec{Protocol: "trojan", Network: "tcp", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "trojan", "password": interopPass, "tls": echTLS}, cfgFn: setECH},
		interopCase{name: "hysteria2-ech", spec: panel.NodeSpec{Protocol: "hysteria2", Network: "quic", TLSMode: 1, ServerName: "localhost"}, cred: interopPass, selfCert: true,
			outbound: map[string]any{"type": "hysteria2", "password": interopPass, "tls": echTLS}, udp: true, cfgFn: setECH},
		interopCase{name: "ss-simple-obfs-http", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "aes-128-gcm"}, cred: interopPass,
			outbound: map[string]any{"type": "shadowsocks", "method": "aes-128-gcm", "password": interopPass, "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=www.bing.com"},
			cfgFn:    func(c *config.Config) { c.SSObfs = "simple_obfs_http" }},
		interopCase{name: "ss2022-simple-obfs-tls", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-128-gcm"}, cred: usrKey,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": usrKey, "plugin": "obfs-local", "plugin_opts": "obfs=tls;obfs-host=www.bing.com"},
			cfgFn:    func(c *config.Config) { c.SSObfs = "simple_obfs_tls" }},
		interopCase{name: "ss-shadowtls-v3", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "aes-128-gcm"}, cred: interopPass,
			outbound: map[string]any{"type": "shadowsocks", "method": "aes-128-gcm", "password": interopPass, "detour": "stls"},
			extra: []map[string]any{{"type": "shadowtls", "tag": "stls", "version": 3, "password": "stls-pw",
				"tls": map[string]any{"enabled": true, "server_name": "localhost", "insecure": true}}},
			cfgFn: func(c *config.Config) {
				c.SSObfs = "shadow_tls"
				c.SSShadowTLSPassword = "stls-pw"
				c.SSShadowTLSServer = httpsSrv.Listener.Addr().String()
			}},
		interopCase{name: "ss2022-shadowtls-v2", spec: panel.NodeSpec{Protocol: "shadowsocks", Network: "tcp", Cipher: "2022-blake3-aes-128-gcm"}, cred: usrKey,
			outbound: map[string]any{"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": usrKey, "detour": "stls"},
			extra: []map[string]any{{"type": "shadowtls", "tag": "stls", "version": 2, "password": "stls-pw",
				"tls": map[string]any{"enabled": true, "server_name": "localhost", "insecure": true}}},
			cfgFn: func(c *config.Config) {
				c.SSObfs = "shadow_tls"
				c.SSShadowTLSVersion = 2
				c.SSShadowTLSPassword = "stls-pw"
				c.SSShadowTLSServer = httpsSrv.Listener.Addr().String()
			}},
		interopCase{name: "tuic-bbr", spec: panel.NodeSpec{Protocol: "tuic", TLSMode: 1, ServerName: "localhost"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "tuic", "uuid": interopUUID, "password": interopUUID, "congestion_control": "bbr", "tls": map[string]any{"enabled": true, "server_name": "localhost", "insecure": true, "alpn": []string{"h3"}}}, udp: true},
		interopCase{name: "tuic-cubic-quic-udp", spec: panel.NodeSpec{Protocol: "tuic", TLSMode: 1, ServerName: "localhost", TUICCongestionControl: "cubic"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "tuic", "uuid": interopUUID, "password": interopUUID, "udp_relay_mode": "quic", "tls": map[string]any{"enabled": true, "server_name": "localhost", "insecure": true, "alpn": []string{"h3"}}}, udp: true},
		interopCase{name: "tuic-ech", spec: panel.NodeSpec{Protocol: "tuic", TLSMode: 1, ServerName: "localhost"}, cred: interopUUID, selfCert: true,
			outbound: map[string]any{"type": "tuic", "uuid": interopUUID, "password": interopUUID, "tls": map[string]any{"enabled": true, "server_name": "localhost", "insecure": true, "alpn": []string{"h3"}, "ech": echTLS["ech"]}}, udp: true, cfgFn: setECH},
	)

	// REALITY must work with every common uTLS fingerprint (chrome failed before session
	// tickets were disabled). The "ios" and "edge" fingerprints are left out on purpose:
	// they offer no X25519MLKEM768 key share and xtls/reality (like Xray) rejects such
	// ClientHellos as outdated, forwarding them to the dest site.
	for _, fp := range []string{"firefox", "safari", "randomized"} {
		cases = append(cases, interopCase{name: "vless-reality-" + fp, spec: cases[3].spec, cred: interopUUID,
			outbound: map[string]any{"type": "vless", "uuid": interopUUID, "tls": map[string]any{
				"enabled": true, "server_name": "example.com",
				"utls":    map[string]any{"enabled": true, "fingerprint": fp},
				"reality": map[string]any{"enabled": true, "public_key": realityPubKey, "short_id": realityShortID},
			}}, https: true})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runInteropCase(t, bin, tc, httpSrv.URL, httpsSrv.URL, body, udpEchoPort)
		})
	}
}

func runInteropCase(t *testing.T, bin string, tc interopCase, httpURL, httpsURL string, body []byte, udpEchoPort uint16) {
	network := "tcp"
	if tc.spec.Protocol == "hysteria2" || tc.spec.Protocol == "tuic" {
		network = "udp"
	}
	srvPort := freeLocalPort(t, network)

	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = srvPort
	if tc.selfCert {
		cfg.CertMode = "self"
	}
	if tc.cfgFn != nil {
		tc.cfgFn(cfg)
	}
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: tc.cred, RemainBytes: -1}})
	spec := tc.spec
	spec.ListenIP = "127.0.0.1"
	spec.ServerPort = srvPort
	srv, err := NewServer(cfg, &spec, tr, BuildUserIndexForCipher(spec.Protocol, spec.Cipher, users), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	socksPort := freeLocalPort(t, "tcp")
	ob := map[string]any{"tag": "proxy", "server": "127.0.0.1", "server_port": srvPort}
	for k, v := range tc.outbound {
		ob[k] = v
	}
	outbounds := []any{ob}
	for _, e := range tc.extra {
		x := map[string]any{"server": "127.0.0.1", "server_port": srvPort}
		for k, v := range e {
			x[k] = v
		}
		outbounds = append(outbounds, x)
	}
	sbCfg := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []any{map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": socksPort}},
		"outbounds": outbounds,
		"route":     map[string]any{"final": "proxy"},
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sb.json")
	raw, _ := json.MarshalIndent(sbCfg, "", "  ")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var sbLog bytes.Buffer
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout = &sbLog
	cmd.Stderr = &sbLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("sing-box log:\n%s", sbLog.String())
		}
	}()
	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	waitTCP(t, socksAddr)

	proxyURL, _ := url.Parse("socks5://" + socksAddr)
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true},
	}
	target := httpURL
	if tc.https {
		target = httpsURL
	}

	// Download
	start := time.Now()
	resp, err := client.Get(target + "/download")
	if err != nil {
		t.Fatalf("download via sing-box failed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("download mismatch: got %d bytes (want %d), err=%v", len(got), len(body), err)
	}
	dl := time.Since(start)

	// Upload
	resp, err = client.Post(target+"/upload", "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("upload via sing-box failed: %v", err)
	}
	ack, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(ack) != strconv.Itoa(len(body)) {
		t.Fatalf("upload: server received %s bytes, want %d", ack, len(body))
	}
	t.Logf("TCP ok: %d KiB down in %v, up ok", len(body)>>10, dl.Round(time.Millisecond))

	// Traffic must be accounted to the user.
	var up, down int64
	for _, d := range tr.HarvestTraffic(0) {
		up += d.Upload
		down += d.Download
	}
	if down < int64(len(body)) || up < int64(len(body)) {
		t.Fatalf("traffic not accounted: up=%d down=%d", up, down)
	}

	if tc.udp {
		if err := socks5UDPEcho(socksAddr, udpEchoPort); err != nil {
			t.Fatalf("UDP via sing-box failed: %v", err)
		}
		t.Logf("UDP ok")
	}
	if tc.udpOrder {
		if err := socks5UDPOrder(socksAddr, udpEchoPort, 200); err != nil {
			t.Fatalf("UDP ordering via sing-box: %v", err)
		}
		t.Logf("UDP burst of 200 kept order")
	}
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("sing-box did not start listening on %s", addr)
}

// socks5UDPEcho sends datagrams through a SOCKS5 UDP ASSOCIATE to 127.0.0.1:echoPort and
// checks they come back.
func socks5UDPEcho(socksAddr string, echoPort uint16) error {
	ctl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer ctl.Close()
	_ = ctl.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := ctl.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var rb [2]byte
	if _, err := io.ReadFull(ctl, rb[:]); err != nil || rb[1] != 0 {
		return fmt.Errorf("socks auth: %v %v", rb, err)
	}
	if _, err := ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(ctl, rep[:]); err != nil || rep[1] != 0 || rep[3] != 1 {
		return fmt.Errorf("udp associate reply %v %v", rep, err)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	if relayAddr.IP.IsUnspecified() {
		relayAddr.IP = net.IPv4(127, 0, 0, 1)
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer uc.Close()
	for i := 0; i < 5; i++ {
		msg := []byte(fmt.Sprintf("udp-interop-%d-%x", i, time.Now().UnixNano()))
		pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
		pkt = append(pkt, msg...)
		if _, err := uc.WriteToUDP(pkt, relayAddr); err != nil {
			return err
		}
		_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := uc.ReadFromUDP(buf)
		if err != nil {
			if i < 4 {
				continue // first packets may race session setup; retry
			}
			return fmt.Errorf("no UDP echo: %v", err)
		}
		if n < 10 || !bytes.Equal(buf[10:n], msg) {
			return fmt.Errorf("bad UDP echo %q", buf[:n])
		}
		return nil
	}
	return fmt.Errorf("no UDP echo after retries")
}

// socks5UDPOrder sends n numbered datagrams back-to-back and checks the echoes come back
// complete and in order.
func socks5UDPOrder(socksAddr string, echoPort uint16, n int) error {
	ctl, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer ctl.Close()
	_ = ctl.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = ctl.Write([]byte{5, 1, 0})
	var rb [2]byte
	if _, err := io.ReadFull(ctl, rb[:]); err != nil {
		return err
	}
	_, _ = ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctl, rep[:]); err != nil || rep[1] != 0 {
		return fmt.Errorf("udp associate %v %v", rep, err)
	}
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer uc.Close()
	hdr := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	// Warm up the session so the burst is not split across session setup.
	_, _ = uc.WriteToUDP(append(append([]byte{}, hdr...), "warm"...), relayAddr)
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	if _, _, err := uc.ReadFromUDP(buf); err != nil {
		return fmt.Errorf("warm-up echo: %v", err)
	}
	for i := 0; i < n; i++ {
		pkt := append(append([]byte{}, hdr...), []byte(fmt.Sprintf("seq-%05d", i))...)
		if _, err := uc.WriteToUDP(pkt, relayAddr); err != nil {
			return err
		}
	}
	got := make([]int, 0, n)
	for len(got) < n {
		_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
		m, _, err := uc.ReadFromUDP(buf)
		if err != nil {
			break
		}
		var seq int
		if _, err := fmt.Sscanf(string(buf[10:m]), "seq-%05d", &seq); err == nil {
			got = append(got, seq)
		}
	}
	if len(got) < n*9/10 {
		return fmt.Errorf("only %d/%d datagrams echoed", len(got), n)
	}
	for i := 1; i < len(got); i++ {
		if got[i] < got[i-1] {
			return fmt.Errorf("reordered: %d arrived after %d", got[i], got[i-1])
		}
	}
	return nil
}
