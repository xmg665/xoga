package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func TestHy2ServerTxBpsMatchesOfficialServer(t *testing.T) {
	cases := []struct {
		rx     string
		upMbps int
		ignore bool
		want   uint64
	}{
		{"12500000", 0, false, 12500000}, // client 100 Mbps, node unlimited -> Brutal at client rate
		{"12500000", 50, false, 6250000}, // capped by node up_mbps
		{"1000000", 50, false, 1000000},  // client slower than node cap
		{"0", 50, false, 0},              // client unknown -> default CC
		{"", 50, false, 0},               // missing header -> default CC
		{"garbage", 50, false, 0},        // invalid -> default CC
		{"12500000", 50, true, 0},        // ignore_client_bandwidth -> default CC
	}
	for _, c := range cases {
		if got := hy2ServerTxBps(c.rx, c.upMbps, c.ignore); got != c.want {
			t.Errorf("hy2ServerTxBps(%q,%d,%v)=%d want %d", c.rx, c.upMbps, c.ignore, got, c.want)
		}
	}
}

// Download through Hysteria 2 with the client declaring 40 Mbps receive: Brutal must pace the
// server's sending to ~5 MB/s (instead of loopback speed) and still deliver every byte.
func TestHy2BrutalPacesDownloadToClientRate(t *testing.T) {
	rate := hy2DownloadRate(t, "5000000") // 40 Mbps
	// Brutal allows short bursts, so allow some slack above 5 MB/s, but loopback without
	// pacing runs at hundreds of MB/s.
	if rate > 9e6 {
		t.Fatalf("download not paced by Brutal: %.1f MB/s", rate/1e6)
	}
}

// Without a declared client bandwidth the server uses BBR: the download must complete and
// must not be capped at a Brutal rate.
func TestHy2BBRWhenClientBandwidthUnknown(t *testing.T) {
	if rate := hy2DownloadRate(t, "0"); rate < 9e6 {
		t.Fatalf("BBR download unexpectedly slow on loopback: %.1f MB/s", rate/1e6)
	}
}

func hy2DownloadRate(t *testing.T, clientRx string) float64 {
	t.Helper()
	const total = 4 << 20
	srcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srcLn.Close()
	go func() {
		for {
			c, err := srcLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write(bytes.Repeat([]byte("D"), total))
			}(c)
		}
	}()
	srcPort := srcLn.Addr().(*net.TCPAddr).Port

	hy2Port := freeLocalPort(t, "udp")
	cfg := config.Default()
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = hy2Port
	cfg.CertMode = "self"
	tr := stats.NewTracker(cfg)
	secret := "hy2-brutal-user"
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: secret, RemainBytes: -1}})
	spec := &panel.NodeSpec{Protocol: "hysteria2", ListenIP: "127.0.0.1", ServerPort: hy2Port, Network: "quic", TLSMode: 1, ServerName: "localhost"}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("hysteria2", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qconn.CloseWithError(0, "")
	cConn := (&http3.Transport{}).NewClientConn(qconn)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	req.Header.Set("Hysteria-Auth", secret)
	req.Header.Set("Hysteria-CC-RX", clientRx)
	resp, err := cConn.RoundTrip(req)
	if err != nil || resp.StatusCode != 233 {
		t.Fatalf("auth failed: %v %v", err, resp)
	}
	resp.Body.Close()

	qstr, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(srcPort))
	var r []byte
	r = quicvarint.Append(r, hy2FrameTCPRequest)
	r = quicvarint.Append(r, uint64(len(target)))
	r = append(r, target...)
	r = quicvarint.Append(r, 0)
	if _, err := qstr.Write(r); err != nil {
		t.Fatal(err)
	}
	var st [1]byte
	if _, err := io.ReadFull(qstr, st[:]); err != nil || st[0] != 0 {
		t.Fatalf("status %v %v", st, err)
	}
	vr := quicvarint.NewReader(qstr)
	if n, _ := quicvarint.Read(vr); n > 0 {
		_, _ = io.CopyN(io.Discard, qstr, int64(n))
	}
	if n, _ := quicvarint.Read(vr); n > 0 {
		_, _ = io.CopyN(io.Discard, qstr, int64(n))
	}
	start := time.Now()
	got, err := io.CopyN(io.Discard, qstr, total)
	elapsed := time.Since(start)
	if err != nil || got != total {
		t.Fatalf("downloaded %d/%d: %v", got, total, err)
	}
	rate := float64(total) / elapsed.Seconds()
	t.Logf("CC-RX=%s: downloaded %d bytes in %v (%.1f MB/s)", clientRx, total, elapsed, rate/1e6)
	return rate
}
