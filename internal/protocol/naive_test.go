package protocol

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func startNaiveTestServer(t *testing.T) (int, *stats.Tracker) {
	t.Helper()
	cfg := config.Default()
	cfg.CertMode = "self"
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 7, UUIDOrPass: "naive-pass", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "naive", ListenIP: "127.0.0.1", ServerPort: port, ServerName: "localhost", TLSMode: 1}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("naive", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return port, tr
}

type naiveClientConn struct {
	r io.Reader
	w io.Writer
	p naivePadding
}

func (c *naiveClientConn) Read(b []byte) (int, error) {
	for {
		n, err := c.p.read(c.r, b)
		if n > 0 || err != nil {
			return n, err
		}
	}
}
func (c *naiveClientConn) Write(b []byte) (int, error) { return c.p.write(c.w, b) }

func naiveEcho(t *testing.T, rw io.ReadWriter) {
	t.Helper()
	for i := 0; i < 12; i++ { // crosses the 8 padded frames
		msg := []byte("naive-round-" + strconv.Itoa(i))
		if _, err := rw.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(rw, got); err != nil || string(got) != string(msg) {
			t.Fatalf("round %d: %q %v", i, got, err)
		}
	}
}

func TestNaiveH2AndH1Connect(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	port, tr := startNaiveTestServer(t)
	target := net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort)))
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:naive-pass"))
	addr := "127.0.0.1:" + strconv.Itoa(port)

	t.Run("h2", func(t *testing.T) {
		tc, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		defer tc.Close()
		cc, err := (&http2.Transport{}).NewClientConn(tc)
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodConnect, "https://"+target, pr)
		req.Host = target
		req.Header.Set("Proxy-Authorization", auth)
		req.Header.Set("Padding", naivePaddingHeader())
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || resp.Header.Get("Padding") == "" {
			t.Fatalf("status %d padding %q", resp.StatusCode, resp.Header.Get("Padding"))
		}
		naiveEcho(t, &naiveClientConn{r: resp.Body, w: pw})
		pw.Close()

		// Wrong password looks like a web server.
		req2, _ := http.NewRequest(http.MethodConnect, "https://"+target, nil)
		req2.Host = target
		req2.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:bad")))
		req2.Header.Set("Padding", naivePaddingHeader())
		resp2, err := cc.RoundTrip(req2)
		if err != nil {
			t.Fatal(err)
		}
		if resp2.StatusCode != 404 || resp2.Header.Get("Server") != "nginx" {
			t.Fatalf("bad auth: %d %q", resp2.StatusCode, resp2.Header.Get("Server"))
		}
	})

	t.Run("http1.1", func(t *testing.T) {
		tc, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer tc.Close()
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(tc, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: "+auth+"\r\nPadding: "+naivePaddingHeader()+"\r\n\r\n")
		br := bufio.NewReader(tc)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("connect: %v %v", resp, err)
		}
		naiveEcho(t, &naiveClientConn{r: br, w: tc})
	})

	time.Sleep(200 * time.Millisecond)
	var up int64
	for _, d := range tr.HarvestTraffic(0) {
		up += d.Upload
	}
	if up == 0 {
		t.Fatal("naive traffic not accounted")
	}
}
