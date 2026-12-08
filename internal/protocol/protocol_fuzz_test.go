package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// Fuzz targets feed arbitrary bytes to each protocol's handshake over a real listener. The
// server must never panic or hang; a panic in a handler goroutine fails the whole test binary.
// `go test` runs the seeds; `go test -fuzz=FuzzTrojan ./internal/protocol/` explores further.

var fzServers sync.Map // key -> address

func fzServer(f *testing.F, proto, cipher, cred, flow string) string {
	f.Helper()
	// Rejected handshakes are normally held open for 20-60s to defeat active probing;
	// shorten that so each fuzz input finishes quickly.
	oldMin, oldJitter := probeDrainMin, probeDrainJitter
	probeDrainMin, probeDrainJitter = 5*time.Millisecond, 5*time.Millisecond
	f.Cleanup(func() { probeDrainMin, probeDrainJitter = oldMin, oldJitter })

	cfg := config.Default()
	cfg.ForceCloseSSL = true
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: cred}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	spec := &panel.NodeSpec{Protocol: proto, ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp", Cipher: cipher, Flow: flow}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher(proto, cipher, users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		f.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		f.Fatal(err)
	}
	f.Cleanup(srv.Close)
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func fzRun(t *testing.T, addr string, data []byte) {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(data)
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.Copy(io.Discard, c)
}

// closedPortAddr is a SOCKS-style IPv4 address for 127.0.0.1:1 so seeds that authenticate
// dial something that refuses immediately instead of the internet.
var closedPortAddr = []byte{0x01, 127, 0, 0, 1, 0, 1}

const fzUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

func fzUUIDBytes() []byte {
	b, _ := hex.DecodeString("b831381d63244d53ad4f8cda48b30811")
	return b
}

func FuzzTrojan(f *testing.F) {
	addr := fzServer(f, "trojan", "", "trojan-pass", "")
	sum := sha256.Sum224([]byte("trojan-pass"))
	auth := hex.EncodeToString(sum[:])
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	f.Add([]byte(auth + "\r\n\x01" + string(closedPortAddr) + "\r\nhello"))
	f.Add([]byte(auth + "\r\n\x03" + string(closedPortAddr) + "\r\n"))
	f.Add([]byte(auth + "\r\n\x01\x03\xff"))
	f.Add([]byte(auth))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func vlessSeeds(f *testing.F) {
	id := string(fzUUIDBytes())
	// ver, uuid, addons len, cmd, port, atyp, addr
	f.Add([]byte("\x00" + id + "\x00\x01\x00\x01\x01\x7f\x00\x00\x01hello"))
	f.Add([]byte("\x00" + id + "\x00\x02\x00\x35\x01\x7f\x00\x00\x01\x00\x05hello"))
	f.Add([]byte("\x00" + id + "\x10\x0a\x10xtls-rprx-vision\x01\x00\x01\x02\x09localhost"))
	f.Add([]byte("\x00" + id + "\xff"))
	f.Add([]byte("\x00" + id + "\x00\x01\x00\x01\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{0})
}

func FuzzVLESS(f *testing.F) {
	addr := fzServer(f, "vless", "", fzUUID, "")
	vlessSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func FuzzVLESSVision(f *testing.F) {
	addr := fzServer(f, "vless", "", fzUUID, "xtls-rprx-vision")
	vlessSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func FuzzAnyTLS(f *testing.F) {
	addr := fzServer(f, "anytls", "", "anytls-pass", "")
	sum := sha256.Sum256([]byte("anytls-pass"))
	f.Add(append(append([]byte{}, sum[:]...), 0, 0))
	f.Add(append(append([]byte{}, sum[:]...), 0, 4, 1, 2, 3, 4, 2, 0, 0, 0, 1, 0, 0))
	f.Add(append(append([]byte{}, sum[:]...), 0, 0, 1, 0, 0, 0, 1, 0xff, 0xff))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func FuzzVMessRaw(f *testing.F) {
	addr := fzServer(f, "vmess", "", fzUUID, "")
	f.Add(make([]byte, 16))
	f.Add(make([]byte, 16+18+16+8))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func FuzzSSAEADRaw(f *testing.F) {
	addr := fzServer(f, "shadowsocks", "aes-128-gcm", "ss-pass", "")
	f.Add(make([]byte, 16+2+16))
	f.Add(make([]byte, 200))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}

func FuzzSS2022Raw(f *testing.F) {
	addr := fzServer(f, "shadowsocks", "2022-blake3-aes-128-gcm", "MTIzNDU2Nzg5MDEyMzQ1Ng==", "")
	f.Add(make([]byte, 16+11+16))
	f.Add(make([]byte, 300))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) { fzRun(t, addr, data) })
}
