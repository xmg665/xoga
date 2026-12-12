package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func trojanRequest(pass, host string, port uint16) []byte {
	h := sha256.Sum224([]byte(pass))
	var b bytes.Buffer
	b.WriteString(hex.EncodeToString(h[:]))
	b.WriteString("\r\n")
	b.WriteByte(1) // CONNECT
	ip := net.ParseIP(host).To4()
	b.WriteByte(1)
	b.Write(ip)
	_ = binary.Write(&b, binary.BigEndian, port)
	b.WriteString("\r\n")
	return b.Bytes()
}

func startXHTTPTrojan(t *testing.T, tlsOn bool, mode string) int {
	t.Helper()
	cfg := config.Default()
	if tlsOn {
		cfg.CertMode = "self"
	} else {
		cfg.ForceCloseSSL = true
	}
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "xh-pass", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "trojan", Network: "xhttp", WSPath: "/xh", XHTTPMode: mode, ListenIP: "127.0.0.1", ServerPort: port, ServerName: "localhost"}
	if tlsOn {
		spec.TLSMode = 1
	}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return port
}

func xhttpClient(port int, tlsOn, h2 bool) (*http.Client, string) {
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	if tlsOn {
		base = "https://127.0.0.1:" + strconv.Itoa(port)
	}
	var rt http.RoundTripper
	switch {
	case tlsOn && h2:
		rt = &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	case !tlsOn && h2:
		rt = &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, n, a string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}}
	default:
		rt = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxConnsPerHost: 4}
	}
	return &http.Client{Transport: rt, Timeout: 20 * time.Second}, base
}

func xhttpReq(method, url string, body io.Reader) *http.Request {
	req, _ := http.NewRequest(method, url, body)
	req.Header.Set("Referer", url+"?x_padding="+strings.Repeat("X", 200))
	return req
}

func xhttpEchoCheck(t *testing.T, write func([]byte), r io.Reader, rounds int) {
	t.Helper()
	for i := 0; i < rounds; i++ {
		msg := []byte(fmt.Sprintf("xhttp-round-%02d", i))
		write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("round %d: %q %v", i, got, err)
		}
	}
}

func TestXHTTPModes(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	hdr := trojanRequest("xh-pass", echoHost, echoPort)

	for _, tc := range []struct {
		name    string
		tls, h2 bool
		mode    string
	}{
		{"stream-one-tls-h2", true, true, "stream-one"},
		{"stream-up-tls-h2", true, true, "stream-up"},
		{"packet-up-tls-h2", true, true, "packet-up"},
		{"packet-up-h1", true, false, "packet-up"},
		{"stream-one-h2c", false, true, "auto"},
		{"packet-up-plain-h1", false, false, "auto"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := startXHTTPTrojan(t, tc.tls, tc.mode)
			cli, base := xhttpClient(port, tc.tls, tc.h2)
			mode := tc.mode
			if mode == "auto" {
				if tc.h2 {
					mode = "stream-one"
				} else {
					mode = "packet-up"
				}
			}
			switch mode {
			case "stream-one":
				pr, pw := io.Pipe()
				go func() { _, _ = pw.Write(hdr) }()
				resp, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/", pr))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatalf("status %d", resp.StatusCode)
				}
				xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 5)
				pw.Close()
			case "stream-up":
				sid := "6f1c2b9e-0d7a-4c3f-9e8b-1a2b3c4d5e6f"
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				pr, pw := io.Pipe()
				upDone := make(chan struct{})
				defer close(upDone)
				go func() {
					// Keep the upload response open: closing it resets the h2 stream.
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid, pr))
					if err == nil {
						<-upDone
						r2.Body.Close()
					}
				}()
				_, _ = pw.Write(hdr)
				xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 5)
				pw.Close()
			case "packet-up":
				sid := "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
				seq := 0
				post := func(b []byte) {
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid+"/"+strconv.Itoa(seq), bytes.NewReader(b)))
					seq++
					if err != nil {
						t.Fatal(err)
					}
					r2.Body.Close()
					if r2.StatusCode != 200 {
						t.Fatalf("post status %d", r2.StatusCode)
					}
				}
				// Uploads may arrive before the GET; send seq 0 first.
				post(hdr)
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				xhttpEchoCheck(t, post, resp.Body, 5)
			}
		})
	}

	t.Run("wrong-path-404", func(t *testing.T) {
		port := startXHTTPTrojan(t, true, "")
		cli, base := xhttpClient(port, true, true)
		resp, err := cli.Get(base + "/other")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
}
