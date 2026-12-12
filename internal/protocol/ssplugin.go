package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	shadowtls "github.com/sagernet/sing-shadowtls"
	singlog "github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/xmg665/xoga/internal/logger"
)

// Shadowsocks server-side plugins (heki ss_obfs): shadow_tls (v1/v2/v3),
// simple_obfs_http and simple_obfs_tls.

const (
	ssObfsShadowTLS = "shadow_tls"
	ssObfsHTTP      = "simple_obfs_http"
	ssObfsTLS       = "simple_obfs_tls"
)

// NormalizeSSObfs maps panel / heki / SIP003 spellings to the internal names.
func NormalizeSSObfs(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "shadow_tls", "shadow-tls", "shadowtls":
		return ssObfsShadowTLS
	case "simple_obfs_http", "http", "obfs-http", "simple-obfs-http":
		return ssObfsHTTP
	case "simple_obfs_tls", "tls", "obfs-tls", "simple-obfs-tls":
		return ssObfsTLS
	}
	return ""
}

func (s *Server) ssObfs() string {
	if s.spec.Protocol != "shadowsocks" {
		return ""
	}
	if v := NormalizeSSObfs(s.cfg.SSObfs); v != "" {
		return v
	}
	return NormalizeSSObfs(s.spec.SSObfs)
}

// initSSPlugin prepares plugin state at Start.
func (s *Server) initSSPlugin() error {
	if s.ssObfs() != ssObfsShadowTLS {
		return nil
	}
	ver := s.cfg.SSShadowTLSVersion
	if ver == 0 {
		ver = s.spec.SSShadowTLSVersion
	}
	if ver == 0 {
		ver = 3
	}
	pw := s.cfg.SSShadowTLSPassword
	if pw == "" {
		pw = s.spec.SSShadowTLSPassword
	}
	server := s.cfg.SSShadowTLSServer
	if server == "" {
		server = s.spec.SSShadowTLSServer
	}
	if server == "" && s.spec.SSObfsHost != "" {
		server = s.spec.SSObfsHost
	}
	if server == "" {
		return errors.New("shadow_tls: ss_shadow_tls_server (handshake server) is required")
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "443")
	}
	if ver >= 2 && pw == "" {
		return errors.New("shadow_tls v2/v3: ss_shadow_tls_password is required")
	}
	cfg := shadowtls.ServiceConfig{
		Version:   ver,
		Password:  pw,
		Handshake: shadowtls.HandshakeConfig{Server: M.ParseSocksaddr(server), Dialer: N.SystemDialer},
		Handler:   &ssPluginHandler{s: s},
		Logger:    singlog.NOP(),
	}
	if ver == 3 {
		cfg.Users = []shadowtls.User{{Name: "xoga", Password: pw}}
		cfg.StrictMode = true
	}
	svc, err := shadowtls.NewService(cfg)
	if err != nil {
		return fmt.Errorf("shadow_tls: %w", err)
	}
	s.shadowTLS = svc
	logger.Infof("[node %d] Shadowsocks plugin: shadow_tls v%d handshake=%s", s.cfg.NodeID, ver, server)
	return nil
}

type ssPluginHandler struct{ s *Server }

func (h *ssPluginHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.s.dispatchStream(&pluginAddrConn{Conn: conn, remote: source.TCPAddr()})
	if onClose != nil {
		onClose(nil)
	}
}

// pluginAddrConn overrides RemoteAddr with the original client address.
type pluginAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *pluginAddrConn) RemoteAddr() net.Addr {
	if c.remote == nil {
		return c.Conn.RemoteAddr()
	}
	return c.remote
}

// serveSSPlugin unwraps the plugin layer and runs the SS handler. It returns
// false when no plugin is configured.
func (s *Server) serveSSPlugin(conn net.Conn) bool {
	switch s.ssObfs() {
	case ssObfsShadowTLS:
		if s.shadowTLS == nil {
			return false
		}
		if s.isBanned(conn) {
			drainProbe(conn)
			return true
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		src := M.SocksaddrFromNet(conn.RemoteAddr())
		if err := s.shadowTLS.NewConnection(context.Background(), conn, src, M.Socksaddr{}, nil); err != nil {
			logger.Debugf("shadow_tls from %s: %v", conn.RemoteAddr(), err)
		}
		return true
	case ssObfsHTTP:
		c, err := acceptObfsHTTP(conn)
		if err != nil {
			logger.Debugf("simple_obfs_http from %s: %v", conn.RemoteAddr(), err)
			return true
		}
		s.dispatchStream(c)
		return true
	case ssObfsTLS:
		c, err := acceptObfsTLS(conn)
		if err != nil {
			logger.Debugf("simple_obfs_tls from %s: %v", conn.RemoteAddr(), err)
			return true
		}
		s.dispatchStream(c)
		return true
	}
	return false
}

// ---- simple-obfs http ----

type obfsHTTPConn struct {
	net.Conn
	r        io.Reader
	wmu      sync.Mutex
	respSent bool
	wsAccept string
}

func acceptObfsHTTP(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReaderSize(conn, 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("not an obfs http request")
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	h := sha1.New()
	h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	// The request body carries the first payload; the rest of the stream is raw.
	var first []byte
	if req.ContentLength > 0 {
		if req.ContentLength > 64<<10 {
			return nil, errors.New("obfs http body too large")
		}
		first = make([]byte, req.ContentLength)
		if _, err := io.ReadFull(br, first); err != nil {
			return nil, err
		}
	}
	return &obfsHTTPConn{Conn: conn, r: io.MultiReader(bytes.NewReader(first), br), wsAccept: accept}, nil
}

func (c *obfsHTTPConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *obfsHTTPConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !c.respSent {
		c.respSent = true
		hdr := "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.24.0\r\nDate: " +
			time.Now().UTC().Format(http.TimeFormat) +
			"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + c.wsAccept + "\r\n\r\n"
		buf := make([]byte, 0, len(hdr)+len(b))
		buf = append(append(buf, hdr...), b...)
		if _, err := c.Conn.Write(buf); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// ---- simple-obfs tls ----

type obfsTLSConn struct {
	net.Conn
	pending  []byte
	remain   int
	wmu      sync.Mutex
	sentHead bool
	sid      []byte
}

func acceptObfsTLS(conn net.Conn) (net.Conn, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	rec := make([]byte, n)
	if _, err := io.ReadFull(conn, rec); err != nil {
		return nil, err
	}
	data, sid, err := parseObfsClientHello(rec)
	if err != nil {
		return nil, err
	}
	return &obfsTLSConn{Conn: conn, pending: data, sid: sid}, nil
}

// parseObfsClientHello returns the session-ticket payload and session id.
func parseObfsClientHello(b []byte) ([]byte, []byte, error) {
	bad := errors.New("bad obfs ClientHello")
	if len(b) < 4+2+32+1 || b[0] != 1 {
		return nil, nil, bad
	}
	p := 4 + 2 + 32
	sidLen := int(b[p])
	p++
	if p+sidLen+2 > len(b) {
		return nil, nil, bad
	}
	sid := b[p : p+sidLen]
	p += sidLen
	cs := int(binary.BigEndian.Uint16(b[p:]))
	p += 2 + cs
	if p+1 > len(b) {
		return nil, nil, bad
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return nil, nil, bad
	}
	extEnd := p + 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if extEnd > len(b) {
		return nil, nil, bad
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[p:])
		l := int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+l > extEnd {
			return nil, nil, bad
		}
		if typ == 0x0023 {
			return append([]byte(nil), b[p:p+l]...), append([]byte(nil), sid...), nil
		}
		p += l
	}
	return nil, nil, errors.New("obfs ClientHello has no session ticket")
}

func (c *obfsTLSConn) Read(b []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	for c.remain == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[0] != 0x17 {
			return 0, errors.New("unexpected obfs tls record")
		}
		c.remain = int(binary.BigEndian.Uint16(hdr[3:]))
	}
	if len(b) > c.remain {
		b = b[:c.remain]
	}
	n, err := c.Conn.Read(b)
	c.remain -= n
	return n, err
}

func (c *obfsTLSConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := len(b)
	for len(b) > 0 {
		chunk := b
		if len(chunk) > 1<<14 {
			chunk = chunk[:1<<14]
		}
		var out []byte
		if !c.sentHead {
			c.sentHead = true
			out = obfsServerHello(c.sid)
			out = append(out, 0x16, 0x03, 0x03)
		} else {
			out = []byte{0x17, 0x03, 0x03}
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(chunk)))
		out = append(out, chunk...)
		if _, err := c.Conn.Write(out); err != nil {
			return total - len(b), err
		}
		b = b[len(chunk):]
	}
	return total, nil
}

// obfsServerHello builds the fixed 102-byte ServerHello + ChangeCipherSpec
// prefix that simple-obfs clients skip (96 + 6 bytes).
func obfsServerHello(sid []byte) []byte {
	out := make([]byte, 0, 102)
	out = append(out, 0x16, 0x03, 0x01, 0x00, 91) // handshake record, 91 bytes
	out = append(out, 0x02, 0x00, 0x00, 87)       // ServerHello, 87 bytes
	out = append(out, 0x03, 0x03)
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	binary.BigEndian.PutUint32(rnd[:4], uint32(time.Now().Unix()))
	out = append(out, rnd[:]...)
	var sid32 [32]byte
	copy(sid32[:], sid)
	out = append(out, 32)
	out = append(out, sid32[:]...)
	out = append(out, 0xcc, 0xa8, 0x00)                   // cipher suite, no compression
	out = append(out, 0x00, 0x0f)                         // extensions length 15
	out = append(out, 0xff, 0x01, 0x00, 0x01, 0x00)       // renegotiation_info
	out = append(out, 0x00, 0x17, 0x00, 0x00)             // extended master secret
	out = append(out, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00) // ec_point_formats
	out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01) // ChangeCipherSpec
	return out
}
