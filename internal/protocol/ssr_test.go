package protocol

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// A ShadowsocksR client written from the reference client behaviour
// (shadowsocksr-libev / mihomo), used to drive the server end to end.

// ---- client obfs ----

func ssrClientObfs(conn net.Conn, obfs string, key []byte) (net.Conn, error) {
	switch obfs {
	case "plain":
		return conn, nil
	case "http_simple", "http_post":
		return &ssrHTTPClient{Conn: conn, post: obfs == "http_post"}, nil
	case "tls1.2_ticket_auth":
		return ssrTLSTicketClient(conn, key)
	}
	return nil, errors.New("bad obfs")
}

type ssrHTTPClient struct {
	net.Conn
	post     bool
	sent     bool
	br       *bufio.Reader
	gotReply bool
}

func (c *ssrHTTPClient) Write(b []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(b)
	}
	c.sent = true
	n := len(b)
	if n > 60 {
		n = 30 + mrand.IntN(30)
	}
	var buf bytes.Buffer
	if c.post {
		buf.WriteString("POST /")
	} else {
		buf.WriteString("GET /")
	}
	for _, x := range b[:n] {
		fmt.Fprintf(&buf, "%%%02x", x)
	}
	buf.WriteString(" HTTP/1.1\r\nHost: www.bing.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n")
	buf.Write(b[n:])
	if _, err := c.Conn.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *ssrHTTPClient) Read(b []byte) (int, error) {
	if !c.gotReply {
		c.br = bufio.NewReader(c.Conn)
		for {
			l, err := c.br.ReadString('\n')
			if err != nil {
				return 0, err
			}
			if l == "\r\n" {
				break
			}
		}
		c.gotReply = true
	}
	return c.br.Read(b)
}

func ssrTLSTicketClient(conn net.Conn, key []byte) (net.Conn, error) {
	clientID := make([]byte, 32)
	_, _ = rand.Read(clientID)
	var data bytes.Buffer
	data.Write([]byte{3, 3})
	auth := make([]byte, 22)
	binary.BigEndian.PutUint32(auth, uint32(time.Now().Unix()))
	_, _ = rand.Read(auth[4:])
	data.Write(auth)
	data.Write(ssrTicketHMAC(key, clientID, auth))
	data.WriteByte(0x20)
	data.Write(clientID)
	data.Write([]byte{0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f, 0x01, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00})
	var hello bytes.Buffer
	hello.Write([]byte{0x16, 3, 1})
	_ = binary.Write(&hello, binary.BigEndian, uint16(data.Len()+4))
	hello.Write([]byte{1, 0})
	_ = binary.Write(&hello, binary.BigEndian, uint16(data.Len()))
	hello.Write(data.Bytes())
	if _, err := conn.Write(hello.Bytes()); err != nil {
		return nil, err
	}
	// ServerHello record, CCS (6), Finished record
	var rec []byte
	for i := 0; i < 3; i++ {
		h := make([]byte, 5)
		if _, err := io.ReadFull(conn, h); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return nil, err
		}
		rec = append(append(rec, h...), body...)
	}
	if !hmac.Equal(rec[33:43], ssrTicketHMAC(key, clientID, rec[11:33])) || !hmac.Equal(rec[len(rec)-10:], ssrTicketHMAC(key, clientID, rec[:len(rec)-10])) {
		return nil, errors.New("bad server hello")
	}
	fin := []byte{0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 0x20}
	pad := make([]byte, 22)
	_, _ = rand.Read(pad)
	fin = append(fin, pad...)
	fin = append(fin, ssrTicketHMAC(key, clientID, fin)...)
	if _, err := conn.Write(fin); err != nil {
		return nil, err
	}
	return &ssrTLSTicketConn{Conn: conn, key: key, clientID: clientID}, nil
}

// ---- client protocol ----

type ssrClient struct {
	net.Conn
	c        *ssrCipherConn
	proto    string
	key      []byte
	uid      uint32
	userKey  []byte
	h        func() hash.Hash
	sentHead bool
	packID   uint32
	recvID   uint32
	br       *bufio.Reader
	pending  []byte
	// chain
	lch, lsh []byte
	enc, dec cipher.Stream
	rc, rs   xorshift128p
	randLen  chainRandLen
	overhead int
}

func newSSRClient(c *ssrCipherConn, proto string, key []byte, uid uint32, pass string) *ssrClient {
	cl := &ssrClient{Conn: c, c: c, proto: proto, key: key, uid: uid, packID: 1, recvID: 1, br: bufio.NewReader(c), overhead: 9}
	switch proto {
	case "auth_aes128_md5":
		s := md5.Sum([]byte(pass))
		cl.userKey, cl.h = s[:], md5.New
	case "auth_aes128_sha1":
		s := sha1.Sum([]byte(pass))
		cl.userKey, cl.h = s[:], sha1.New
	default:
		cl.userKey, cl.h = []byte(pass), md5.New
		cl.randLen = chainARandLen
		if proto == "auth_chain_b" {
			cl.randLen = chainBRandLen(key, cl.overhead)
		}
	}
	return cl
}

func encSSRAuthBlock(userKey []byte, salt string, a, b int) []byte {
	p := make([]byte, 16)
	binary.LittleEndian.PutUint32(p, uint32(time.Now().Unix()))
	_, _ = rand.Read(p[4:12])
	binary.LittleEndian.PutUint16(p[12:], uint16(a))
	binary.LittleEndian.PutUint16(p[14:], uint16(b))
	blk, _ := aes.NewCipher(evpBytesToKey(base64.StdEncoding.EncodeToString(userKey)+salt, 16))
	cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(p, p)
	return p
}

func (cl *ssrClient) Write(b []byte) (int, error) {
	_ = cl.c.initSend()
	var out bytes.Buffer
	data := append([]byte(nil), b...)
	if strings.HasPrefix(cl.proto, "auth_aes128") {
		if !cl.sentHead {
			cl.sentHead = true
			n := len(data)
			if n > 100 {
				n = 100
			}
			macKey := concatBytes(cl.c.sendIV, cl.key)
			rl := mrand.IntN(300)
			total := 31 + rl + n + 4
			out.WriteByte(byte(mrand.IntN(256)))
			out.Write(ssrHMAC(cl.h, macKey, out.Bytes())[:6])
			_ = binary.Write(&out, binary.LittleEndian, cl.uid)
			out.Write(encSSRAuthBlock(cl.userKey, cl.proto, total, rl))
			out.Write(ssrHMAC(cl.h, macKey, out.Bytes()[7:])[:4])
			pad := make([]byte, rl)
			out.Write(pad)
			out.Write(data[:n])
			out.Write(ssrHMAC(cl.h, cl.userKey, out.Bytes())[:4])
			data = data[n:]
		}
		for len(data) > 0 {
			n := min(len(data), 8100)
			rl := mrand.IntN(400) // exercises the 255 + uint16 prefix too
			start := out.Len()
			total := 4 + n + 4 + rl + 1
			if rl >= 128 {
				total += 2
			}
			mk := leKey(cl.userKey, cl.packID)
			cl.packID++
			_ = binary.Write(&out, binary.LittleEndian, uint16(total))
			out.Write(ssrHMAC(cl.h, mk, out.Bytes()[start:])[:2])
			if rl < 128 {
				out.WriteByte(byte(rl + 1))
			} else {
				out.WriteByte(255)
				_ = binary.Write(&out, binary.LittleEndian, uint16(rl+3))
			}
			out.Write(make([]byte, rl))
			out.Write(data[:n])
			out.Write(ssrHMAC(cl.h, mk, out.Bytes()[start:])[:4])
			data = data[n:]
		}
	} else {
		if !cl.sentHead {
			cl.sentHead = true
			macKey := concatBytes(cl.c.sendIV, cl.key)
			check := make([]byte, 4)
			_, _ = rand.Read(check)
			out.Write(check)
			cl.lch = ssrHMAC(md5.New, macKey, check)
			out.Write(cl.lch[:8])
			_ = binary.Write(&out, binary.LittleEndian, cl.uid^binary.LittleEndian.Uint32(cl.lch[8:12]))
			out.Write(encSSRAuthBlock(cl.userKey, cl.proto, cl.overhead, 0))
			cl.lsh = ssrHMAC(md5.New, cl.userKey, out.Bytes()[12:])
			out.Write(cl.lsh[:4])
			k := evpBytesToKey(base64.StdEncoding.EncodeToString(cl.userKey)+base64.StdEncoding.EncodeToString(cl.lch), 16)
			e, _ := rc4.NewCipher(k)
			d, _ := rc4.NewCipher(k)
			cl.enc, cl.dec = e, d
		}
		for len(data) > 0 {
			n := min(len(data), 2800)
			chunk := data[:n]
			data = data[n:]
			cl.enc.XORKeyStream(chunk, chunk)
			start := out.Len()
			_ = binary.Write(&out, binary.LittleEndian, uint16(n)^binary.LittleEndian.Uint16(cl.lch[14:16]))
			rl := cl.randLen(n, cl.lch, &cl.rc)
			pad := make([]byte, rl)
			if rl > 0 {
				sp := chainRandStart(rl, &cl.rc)
				out.Write(pad[:sp])
				out.Write(chunk)
				out.Write(pad[sp:])
			} else {
				out.Write(chunk)
			}
			cl.lch = ssrHMAC(md5.New, leKey(cl.userKey, cl.packID), out.Bytes()[start:])
			cl.packID++
			out.Write(cl.lch[:2])
		}
	}
	if _, err := cl.c.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (cl *ssrClient) Read(b []byte) (int, error) {
	for len(cl.pending) == 0 {
		var err error
		cl.pending, err = cl.readFrame()
		if err != nil {
			return 0, err
		}
	}
	n := copy(b, cl.pending)
	cl.pending = cl.pending[n:]
	return n, nil
}

func (cl *ssrClient) readFrame() ([]byte, error) {
	if strings.HasPrefix(cl.proto, "auth_aes128") {
		lh := make([]byte, 4)
		if _, err := io.ReadFull(cl.br, lh); err != nil {
			return nil, err
		}
		mk := leKey(cl.userKey, cl.recvID)
		if !hmac.Equal(ssrHMAC(cl.h, mk, lh[:2])[:2], lh[2:]) {
			return nil, errors.New("client: bad len mac")
		}
		l := int(binary.LittleEndian.Uint16(lh))
		p := make([]byte, l)
		copy(p, lh)
		if _, err := io.ReadFull(cl.br, p[4:]); err != nil {
			return nil, err
		}
		if !hmac.Equal(ssrHMAC(cl.h, mk, p[:l-4])[:4], p[l-4:]) {
			return nil, errors.New("client: bad mac")
		}
		cl.recvID++
		pos := int(p[4]) + 4
		if p[4] == 255 {
			pos = int(binary.LittleEndian.Uint16(p[5:7])) + 4
		}
		return p[pos : l-4], nil
	}
	lh := make([]byte, 2)
	if _, err := io.ReadFull(cl.br, lh); err != nil {
		return nil, err
	}
	dl := int(binary.LittleEndian.Uint16(lh) ^ binary.LittleEndian.Uint16(cl.lsh[14:16]))
	rl := cl.randLen(dl, cl.lsh, &cl.rs)
	length := dl + rl
	if length >= 4096 {
		return nil, errors.New("client: frame too long")
	}
	p := make([]byte, length+4)
	copy(p, lh)
	if _, err := io.ReadFull(cl.br, p[2:]); err != nil {
		return nil, err
	}
	hs := ssrHMAC(md5.New, leKey(cl.userKey, cl.recvID), p[:length+2])
	if !hmac.Equal(hs[:2], p[length+2:]) {
		return nil, errors.New("client: bad chain mac")
	}
	cl.lsh = hs
	pos := 2
	if dl > 0 && rl > 0 {
		pos += chainRandStart(rl, &cl.rs)
	}
	d := p[pos : pos+dl]
	cl.dec.XORKeyStream(d, d)
	if cl.recvID == 1 {
		d = d[2:]
	}
	cl.recvID++
	return d, nil
}

func dialSSR(t *testing.T, port int, method, password, proto, obfs string, uid uint32, pass, target string) (net.Conn, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	ci, _ := lookupSSRCipher(method)
	key := evpBytesToKey(password, ci.keyLen)
	oc, err := ssrClientObfs(raw, obfs, key)
	if err != nil {
		raw.Close()
		return nil, err
	}
	cl := newSSRClient(&ssrCipherConn{Conn: oc, ci: ci, key: key}, proto, key, uid, pass)
	host, ps, _ := net.SplitHostPort(target)
	tp, _ := strconv.Atoi(ps)
	hdr := []byte{1}
	hdr = append(hdr, net.ParseIP(host).To4()...)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(tp))
	if _, err := cl.Write(hdr); err != nil {
		raw.Close()
		return nil, err
	}
	return cl, nil
}

func TestSSREndToEnd(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	target := net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort)))
	const userPass = "u7-secret-pass"

	cases := []struct{ method, proto, obfs string }{
		{"aes-256-cfb", "auth_aes128_md5", "plain"},
		{"aes-128-ctr", "auth_aes128_sha1", "http_simple"},
		{"chacha20-ietf", "auth_chain_a", "tls1.2_ticket_auth"},
		{"none", "auth_chain_a", "plain"},
		{"rc4-md5", "auth_chain_b", "http_post"},
		{"aes-256-cfb", "auth_chain_b", "tls1.2_ticket_auth"},
	}
	for _, tc := range cases {
		t.Run(tc.method+"/"+tc.proto+"/"+tc.obfs, func(t *testing.T) {
			cfg := config.Default()
			cfg.ForceCloseSSL = true
			cfg.SSRMethod, cfg.SSRPassword, cfg.SSRProtocol, cfg.SSRObfs = tc.method, "mu-pass", tc.proto, tc.obfs
			tracker := stats.NewTracker(cfg)
			users, _, _, _ := tracker.ReconcileUsers([]stats.SyncUserSpec{{ID: 7, UUIDOrPass: userPass, RemainBytes: -1}, {ID: 8, UUIDOrPass: "other", RemainBytes: -1}})
			port := freeLocalPortNet(t, "tcp")
			spec := &panel.NodeSpec{Protocol: "ssr", ListenIP: "127.0.0.1", ServerPort: port}
			srv, err := NewServer(cfg, spec, tracker, BuildUserIndexForProtocol("ssr", users, 0), acl.NewEngine(false, "", "", "", nil))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			var sent int64
			for _, size := range []int{1, 1000, 300000} {
				c, err := dialSSR(t, port, tc.method, "mu-pass", tc.proto, tc.obfs, 7, userPass, target)
				if err != nil {
					t.Fatal(err)
				}
				data := make([]byte, size)
				_, _ = rand.Read(data)
				go func() {
					for off := 0; off < size; off += 7000 {
						_, _ = c.Write(data[off:min(off+7000, size)])
					}
				}()
				got := make([]byte, size)
				if _, err := io.ReadFull(c, got); err != nil {
					t.Fatalf("size %d: %v", size, err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("size %d: echo mismatch", size)
				}
				c.Close()
				sent += int64(size)
			}
			for _, bad := range []struct {
				uid  uint32
				pass string
			}{{7, "wrong"}, {99, userPass}} {
				c, err := dialSSR(t, port, tc.method, "mu-pass", tc.proto, tc.obfs, bad.uid, bad.pass, target)
				if err == nil {
					_, _ = c.Write([]byte("x"))
					_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
					if _, err := c.Read(make([]byte, 1)); err == nil {
						t.Fatalf("uid %d pass %q was accepted", bad.uid, bad.pass)
					}
					c.Close()
				}
			}
			time.Sleep(200 * time.Millisecond)
			var total int64
			for _, d := range tracker.HarvestTraffic(0) {
				if d.UserID == 7 {
					total += d.Upload + d.Download
				}
			}
			if total < 2*sent {
				t.Fatalf("traffic not counted: got %d want >= %d", total, 2*sent)
			}
		})
	}
}

func TestSSRConfigErrors(t *testing.T) {
	for _, tc := range []struct{ method, pass, proto, obfs string }{
		{"aes-256-cfb", "", "auth_aes128_md5", "plain"},
		{"aes-256-cfb", "x", "origin", "plain"},
		{"aes-256-cfb", "x", "auth_chain_a", "bogus"},
		{"bogus-cipher", "x", "auth_chain_a", "plain"},
	} {
		cfg := config.Default()
		cfg.ForceCloseSSL = true
		cfg.SSRMethod, cfg.SSRPassword, cfg.SSRProtocol, cfg.SSRObfs = tc.method, tc.pass, tc.proto, tc.obfs
		tracker := stats.NewTracker(cfg)
		spec := &panel.NodeSpec{Protocol: "ssr", ListenIP: "127.0.0.1", ServerPort: freeLocalPortNet(t, "tcp")}
		srv, err := NewServer(cfg, spec, tracker, BuildUserIndexForProtocol("ssr", nil, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			continue
		}
		if err := srv.Start(); err == nil {
			srv.Close()
			t.Fatalf("%+v: expected start error", tc)
		}
	}
}
