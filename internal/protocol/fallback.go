package protocol

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"github.com/xmg665/xoga/internal/logger"
)

// probeDrainMin / probeDrainJitter are variables only so tests (fuzzing) can shorten them.
var (
	probeDrainMin    = 20 * time.Second
	probeDrainJitter = 40 * time.Second
)

const (
	probeDrainMaxBytes = 1 << 20
	fallbackDialWait   = 5 * time.Second
	fallbackMaxLife    = 5 * time.Minute
)

// drainProbe keeps a rejected connection open and silently reads (and discards) whatever the
// peer sends until it gives up, a randomized timeout passes, or 1 MiB has been read. Closing
// right after a failed handshake is a well-known active-probing fingerprint; a server that just
// stays quiet looks like any other slow service.
func drainProbe(conn net.Conn) {
	wait := probeDrainMin + rand.N(probeDrainJitter)
	_ = conn.SetDeadline(time.Now().Add(wait))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, probeDrainMaxBytes))
}

// rejectWithFallback handles a connection that failed authentication. When fallback_addr is
// configured, the bytes already received (`consumed`) and the rest of the stream (`rest`) are
// relayed to that address and its reply is sent back, so a prober sees an ordinary website.
// Otherwise the connection is drained silently.
func (s *Server) rejectWithFallback(conn net.Conn, consumed []byte, rest io.Reader) {
	s.noteAuthFailure(conn)
	addr := s.pickFallbackAddr(conn, consumed)
	if addr == "" {
		drainProbe(conn)
		return
	}
	fb, err := net.DialTimeout("tcp", addr, fallbackDialWait)
	if err != nil {
		logger.Debugf("fallback dial %s failed: %v", addr, err)
		drainProbe(conn)
		return
	}
	defer fb.Close()

	deadline := time.Now().Add(fallbackMaxLife)
	_ = conn.SetDeadline(deadline)
	_ = fb.SetDeadline(deadline)

	if len(consumed) > 0 {
		if _, err := fb.Write(consumed); err != nil {
			return
		}
	}
	if rest == nil {
		rest = conn
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(fb, rest)
		if tc, ok := fb.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, fb)
	// Fallback finished replying: unblock the client->fallback copy.
	_ = conn.SetReadDeadline(time.Now())
	<-done
}

// pickFallbackAddr returns the first fallback_rules address whose SNI / ALPN / HTTP path
// conditions all match this connection, else fallback_addr ("" when neither applies).
func (s *Server) pickFallbackAddr(conn net.Conn, consumed []byte) string {
	if s.cfg == nil {
		return ""
	}
	if len(s.cfg.FallbackRules) > 0 {
		sni, alpn := tlsServerNameAndALPN(conn)
		path := httpRequestPath(consumed)
		for _, r := range s.cfg.FallbackRules {
			if r.SNI != "" && !strings.EqualFold(r.SNI, sni) {
				continue
			}
			if r.ALPN != "" && r.ALPN != alpn {
				continue
			}
			if r.Path != "" && !strings.HasPrefix(path, r.Path) {
				continue
			}
			return r.Addr
		}
	}
	return s.cfg.FallbackAddr
}

// tlsServerNameAndALPN digs the TLS connection state out of conn (through wrappers exposing
// NetConn()), returning empty strings for non-TLS connections.
func tlsServerNameAndALPN(conn net.Conn) (sni, alpn string) {
	cur := conn
	for depth := 0; depth < 6 && cur != nil; depth++ {
		if tc, ok := cur.(interface{ ConnectionState() tls.ConnectionState }); ok {
			st := tc.ConnectionState()
			return strings.ToLower(st.ServerName), st.NegotiatedProtocol
		}
		w, ok := cur.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		cur = w.NetConn()
	}
	return "", ""
}

// httpRequestPath returns the path of an HTTP/1.x request line at the start of b ("" if none).
func httpRequestPath(b []byte) string {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	parts := bytes.Fields(line)
	if len(parts) < 3 || !bytes.HasPrefix(parts[2], []byte("HTTP/")) {
		return ""
	}
	return string(parts[1])
}

// peekAuthHeader waits for the first data on br and returns the first n bytes without consuming
// them. ok is false when the first read delivered fewer than n bytes (like Xray, a valid client
// always sends the whole auth header in its first write) or the read failed; the caller should
// then hand the connection to rejectWithFallback with bufferedBytes(br).
func peekAuthHeader(br *bufio.Reader, n int) (hdr []byte, ok bool, readErr error) {
	if _, err := br.Peek(1); err != nil {
		return nil, false, err
	}
	if br.Buffered() < n {
		return nil, false, nil
	}
	hdr, err := br.Peek(n)
	if err != nil {
		return nil, false, err
	}
	return hdr, true, nil
}

// bufferedBytes returns a copy of everything currently buffered in br (without consuming it from
// the caller's point of view; br is then passed as the remaining reader so nothing is replayed twice).
func bufferedBytes(br *bufio.Reader) []byte {
	n := br.Buffered()
	if n == 0 {
		return nil
	}
	b, _ := br.Peek(n)
	out := make([]byte, len(b))
	copy(out, b)
	_, _ = br.Discard(n)
	return out
}
