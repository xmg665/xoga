package protocol

import (
	"bufio"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"github.com/xmg665/xoga/internal/logger"
)

const (
	probeDrainMin      = 20 * time.Second
	probeDrainJitter   = 40 * time.Second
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
	addr := ""
	if s.cfg != nil {
		addr = s.cfg.FallbackAddr
	}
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
