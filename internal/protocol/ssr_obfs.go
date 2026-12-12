package protocol

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ShadowsocksR obfs, server side: plain, http_simple, http_post,
// tls1.2_ticket_auth (and _fastauth).

func ssrAcceptObfs(conn net.Conn, obfs string, key []byte) (net.Conn, error) {
	switch strings.ToLower(strings.TrimSpace(obfs)) {
	case "", "plain", "none", "origin":
		return conn, nil
	case "http_simple", "http_post", "simple_obfs_http":
		return ssrAcceptHTTP(conn)
	case "tls1.2_ticket_auth", "tls1.2_ticket_fastauth":
		return ssrAcceptTLSTicket(conn, key)
	}
	return nil, errors.New("unsupported SSR obfs " + obfs)
}

// ---- http_simple / http_post ----

type ssrHTTPConn struct {
	net.Conn
	r        io.Reader
	wmu      sync.Mutex
	respSent bool
}

func ssrAcceptHTTP(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReaderSize(conn, 8192)
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	f := strings.Fields(line)
	if len(f) < 3 || (f[0] != "GET" && f[0] != "POST") || !strings.HasPrefix(f[1], "/") {
		return nil, errors.New("not an http_simple request")
	}
	head, err := url.PathUnescape(f[1][1:])
	if err != nil {
		return nil, err
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	return &ssrHTTPConn{Conn: conn, r: io.MultiReader(strings.NewReader(head), br)}, nil
}

func (c *ssrHTTPConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *ssrHTTPConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if !c.respSent {
		c.respSent = true
		hdr := "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Encoding: gzip\r\nContent-Type: text/html\r\nDate: " +
			time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\nServer: nginx\r\nVary: Accept-Encoding\r\n\r\n"
		out := append([]byte(hdr), b...)
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// ---- tls1.2_ticket_auth ----

type ssrTLSTicketConn struct {
	net.Conn
	key      []byte
	clientID []byte
	pending  []byte
	remain   int
	wmu      sync.Mutex
}

func ssrTicketHMAC(key, clientID, data []byte) []byte {
	k := make([]byte, 0, len(key)+len(clientID))
	k = append(append(k, key...), clientID...)
	m := hmac.New(sha1.New, k)
	m.Write(data)
	return m.Sum(nil)[:10]
}

func ssrAcceptTLSTicket(conn net.Conn, key []byte) (net.Conn, error) {
	bad := errors.New("bad tls1.2_ticket_auth hello")
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 || hdr[1] != 3 || hdr[2] != 1 {
		return nil, bad
	}
	rec := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(conn, rec); err != nil {
		return nil, err
	}
	// 01 00 len(2) | 03 03 | random(32) | sid_len | sid
	if len(rec) < 4+2+32+1+32 || rec[0] != 1 || rec[4] != 3 || rec[5] != 3 {
		return nil, bad
	}
	random := rec[6:38]
	sidLen := int(rec[38])
	if sidLen < 32 || len(rec) < 39+sidLen {
		return nil, bad
	}
	clientID := append([]byte(nil), rec[39:39+sidLen]...)
	if !hmac.Equal(ssrTicketHMAC(key, clientID, random[:22]), random[22:32]) {
		return nil, bad
	}
	ts := int64(binary.BigEndian.Uint32(random[:4]))
	if d := time.Now().Unix() - ts; d > 86400 || d < -86400 {
		return nil, errors.New("tls1.2_ticket_auth: clock skew")
	}

	// ServerHello + ChangeCipherSpec + Finished, all in one write.
	var data bytes.Buffer
	data.Write([]byte{3, 3})
	var auth [22]byte
	binary.BigEndian.PutUint32(auth[:4], uint32(time.Now().Unix()))
	_, _ = rand.Read(auth[4:])
	data.Write(auth[:])
	data.Write(ssrTicketHMAC(key, clientID, auth[:]))
	data.WriteByte(0x20)
	data.Write(clientID[:32])
	data.Write([]byte{0xc0, 0x2f, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00})
	var out bytes.Buffer
	out.Write([]byte{0x16, 3, 3})
	_ = binary.Write(&out, binary.BigEndian, uint16(data.Len()+4))
	out.Write([]byte{2, 0})
	_ = binary.Write(&out, binary.BigEndian, uint16(data.Len()))
	out.Write(data.Bytes())
	out.Write([]byte{0x14, 3, 3, 0, 1, 1})
	finLen := 32
	if mrand.IntN(2) == 1 {
		finLen = 40
	}
	out.Write([]byte{0x16, 3, 3, 0, byte(finLen)})
	fin := make([]byte, finLen-10)
	_, _ = rand.Read(fin)
	out.Write(fin)
	out.Write(ssrTicketHMAC(key, clientID, out.Bytes()))
	if _, err := conn.Write(out.Bytes()); err != nil {
		return nil, err
	}

	// Client: ChangeCipherSpec(6) + Finished(5 + 22 + 10), then data records.
	fin2 := make([]byte, 43)
	if _, err := io.ReadFull(conn, fin2); err != nil {
		return nil, err
	}
	if !bytes.Equal(fin2[:6], []byte{0x14, 3, 3, 0, 1, 1}) || !bytes.Equal(fin2[6:11], []byte{0x16, 3, 3, 0, 0x20}) ||
		!hmac.Equal(ssrTicketHMAC(key, clientID, fin2[:33]), fin2[33:43]) {
		return nil, errors.New("tls1.2_ticket_auth: bad finished")
	}
	return &ssrTLSTicketConn{Conn: conn, key: key, clientID: clientID}, nil
}

func (c *ssrTLSTicketConn) Read(b []byte) (int, error) {
	for c.remain == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[0] != 0x17 || hdr[1] != 3 || hdr[2] != 3 {
			return 0, errors.New("tls1.2_ticket_auth: bad record")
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

func (c *ssrTLSTicketConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := len(b)
	var out bytes.Buffer
	for len(b) > 0 {
		size := len(b)
		if size > 4096 {
			size = mrand.IntN(4096) + 100
			if size > len(b) {
				size = len(b)
			}
		}
		out.Write([]byte{0x17, 3, 3})
		_ = binary.Write(&out, binary.BigEndian, uint16(size))
		out.Write(b[:size])
		b = b[size:]
	}
	if _, err := c.Conn.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return total, nil
}
