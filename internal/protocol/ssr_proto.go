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
	"hash"
	"io"
	mrand "math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xmg665/xoga/internal/stats"
)

// ShadowsocksR protocol plugins, server side. Single port, many users: the client
// sends "uid:password" as protocol_param and we look the uid up.

var (
	errSSRAuth   = errors.New("ssr: authentication failed")
	errSSRFormat = errors.New("ssr: malformed packet")
)

// ssrUser holds per-user keys derived once on user sync.
type ssrUser struct {
	user    *stats.UserEntry
	raw     []byte // auth_chain user key (the password itself)
	md5Key  []byte // auth_aes128_md5 user key
	sha1Key []byte // auth_aes128_sha1 user key
}

type ssrUserMap map[uint32]*ssrUser

func buildSSRUsers(idx *UserIndex) ssrUserMap {
	if idx == nil {
		return ssrUserMap{}
	}
	m := make(ssrUserMap, len(idx.Users))
	for _, u := range idx.Users {
		if u == nil || u.IsDisabled() || u.ID <= 0 {
			continue
		}
		pw := u.Passwd
		if pw == "" {
			pw = u.UUID
		}
		if pw == "" {
			continue
		}
		m5 := md5.Sum([]byte(pw))
		s1 := sha1.Sum([]byte(pw))
		m[uint32(u.ID)] = &ssrUser{user: u, raw: []byte(pw), md5Key: m5[:], sha1Key: s1[:]}
	}
	return m
}

func ssrHMAC(h func() hash.Hash, key []byte, parts ...[]byte) []byte {
	m := hmac.New(h, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func concatBytes(a []byte, b ...[]byte) []byte {
	out := append([]byte(nil), a...)
	for _, x := range b {
		out = append(out, x...)
	}
	return out
}

func leKey(key []byte, id uint32) []byte {
	out := make([]byte, len(key)+4)
	copy(out, key)
	binary.LittleEndian.PutUint32(out[len(key):], id)
	return out
}

// decryptSSRAuthBlock decrypts the 16-byte AES-128-CBC auth block.
func decryptSSRAuthBlock(userKey []byte, salt string, enc []byte) []byte {
	k := evpBytesToKey(base64.StdEncoding.EncodeToString(userKey)+salt, 16)
	blk, _ := aes.NewCipher(k)
	out := make([]byte, 16)
	cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(out, enc)
	return out
}

func ssrTimeOK(ts uint32) bool {
	d := time.Now().Unix() - int64(ts)
	return d <= 86400 && d >= -86400
}

// ssrProtoConn turns the decrypted SS stream into plain payload.
type ssrProtoConn struct {
	net.Conn
	r   io.Reader
	wmu sync.Mutex
	enc func(b []byte) []byte
}

func (c *ssrProtoConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *ssrProtoConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.Conn.Write(c.enc(b)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// frameReader yields payload one decoded frame at a time.
type frameReader struct {
	next func() ([]byte, error)
	buf  []byte
}

func (f *frameReader) Read(b []byte) (int, error) {
	for len(f.buf) == 0 {
		d, err := f.next()
		if err != nil {
			return 0, err
		}
		f.buf = d
	}
	n := copy(b, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

// ssrAcceptProtocol verifies the client's first packet and returns the user and a
// conn carrying plain payload (the SS address header comes first).
func ssrAcceptProtocol(c *ssrCipherConn, proto string, users ssrUserMap) (net.Conn, *stats.UserEntry, error) {
	br := bufio.NewReaderSize(c, 16*1024)
	// the cipher IV is only known after the first read
	if _, err := br.Peek(1); err != nil {
		return nil, nil, err
	}
	switch strings.ToLower(proto) {
	case "auth_aes128_md5", "auth_aes128_sha1":
		return ssrAcceptAES128(c, br, proto, users)
	case "auth_chain_a", "auth_chain_b":
		return ssrAcceptChain(c, br, proto, users)
	}
	return nil, nil, errors.New("unsupported SSR protocol " + proto)
}

// ---- auth_aes128_md5 / auth_aes128_sha1 ----

func ssrAcceptAES128(c *ssrCipherConn, br *bufio.Reader, proto string, users ssrUserMap) (net.Conn, *stats.UserEntry, error) {
	h := md5.New
	if strings.HasSuffix(proto, "sha1") {
		h = sha1.New
	}
	salt := strings.ToLower(proto)
	macKey := concatBytes(c.recvIV, c.key)
	hdr := make([]byte, 31)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(ssrHMAC(h, macKey, hdr[:1])[:6], hdr[1:7]) {
		return nil, nil, errSSRAuth
	}
	su := users[binary.LittleEndian.Uint32(hdr[7:11])]
	if su == nil {
		return nil, nil, errSSRAuth
	}
	userKey := su.md5Key
	if salt == "auth_aes128_sha1" {
		userKey = su.sha1Key
	}
	if !hmac.Equal(ssrHMAC(h, macKey, hdr[7:27])[:4], hdr[27:31]) {
		return nil, nil, errSSRAuth
	}
	plain := decryptSSRAuthBlock(userKey, salt, hdr[11:27])
	if !ssrTimeOK(binary.LittleEndian.Uint32(plain[:4])) {
		return nil, nil, errSSRAuth
	}
	length := int(binary.LittleEndian.Uint16(plain[12:14]))
	randLen := int(binary.LittleEndian.Uint16(plain[14:16]))
	if length < 31+4+randLen || length > 16*1024 {
		return nil, nil, errSSRFormat
	}
	pkt := make([]byte, length)
	copy(pkt, hdr)
	if _, err := io.ReadFull(br, pkt[31:]); err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(ssrHMAC(h, userKey, pkt[:length-4])[:4], pkt[length-4:]) {
		return nil, nil, errSSRAuth
	}
	first := pkt[31+randLen : length-4]

	recvID := uint32(1)
	gotFirst := false
	next := func() ([]byte, error) {
		if !gotFirst {
			gotFirst = true
			if len(first) > 0 {
				return first, nil
			}
		}
		var lh [4]byte
		if _, err := io.ReadFull(br, lh[:]); err != nil {
			return nil, err
		}
		mk := leKey(userKey, recvID)
		if !hmac.Equal(ssrHMAC(h, mk, lh[:2])[:2], lh[2:4]) {
			return nil, errSSRAuth
		}
		l := int(binary.LittleEndian.Uint16(lh[:2]))
		if l < 7 || l >= 8192 {
			return nil, errSSRFormat
		}
		p := make([]byte, l)
		copy(p, lh[:])
		if _, err := io.ReadFull(br, p[4:]); err != nil {
			return nil, err
		}
		if !hmac.Equal(ssrHMAC(h, mk, p[:l-4])[:4], p[l-4:]) {
			return nil, errSSRAuth
		}
		recvID++
		pos := int(p[4])
		if pos < 255 {
			pos += 4
		} else {
			pos = int(binary.LittleEndian.Uint16(p[5:7])) + 4
		}
		if pos > l-4 {
			return nil, errSSRFormat
		}
		return p[pos : l-4], nil
	}

	packID := uint32(1)
	enc := func(b []byte) []byte {
		var out bytes.Buffer
		for len(b) > 0 || out.Len() == 0 {
			n := len(b)
			if n > 8100 {
				n = 8100
			}
			data := b[:n]
			b = b[n:]
			randLen := 0
			if n < 1200 {
				randLen = mrand.IntN(64)
			}
			total := 2 + 2 + 1 + randLen + n + 4
			start := out.Len()
			mk := leKey(userKey, packID)
			packID++
			_ = binary.Write(&out, binary.LittleEndian, uint16(total))
			out.Write(ssrHMAC(h, mk, out.Bytes()[start:start+2])[:2])
			out.WriteByte(byte(randLen + 1))
			pad := make([]byte, randLen)
			_, _ = rand.Read(pad)
			out.Write(pad)
			out.Write(data)
			out.Write(ssrHMAC(h, mk, out.Bytes()[start:])[:4])
			if len(b) == 0 {
				break
			}
		}
		return out.Bytes()
	}
	return &ssrProtoConn{Conn: c, r: &frameReader{next: next}, enc: enc}, su.user, nil
}

// ---- auth_chain_a / auth_chain_b ----

type xorshift128p struct{ s [2]uint64 }

func (r *xorshift128p) next() uint64 {
	x, y := r.s[0], r.s[1]
	r.s[0] = y
	x ^= x << 23
	x ^= y ^ (x >> 17) ^ (y >> 26)
	r.s[1] = x
	return x + y
}

func (r *xorshift128p) initFromBin(bin []byte) {
	var full [16]byte
	copy(full[:], bin)
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:])
}

func (r *xorshift128p) initFromBinLen(bin []byte, length int) {
	var full [16]byte
	copy(full[:], bin)
	binary.LittleEndian.PutUint16(full[:], uint16(length))
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:])
	for i := 0; i < 4; i++ {
		r.next()
	}
}

func chainRandStart(length int, r *xorshift128p) int {
	if length == 0 {
		return 0
	}
	return int(int64(r.next()%8589934609) % int64(length))
}

type chainRandLen func(length int, lastHash []byte, r *xorshift128p) int

func chainARandLen(length int, lastHash []byte, r *xorshift128p) int {
	if length > 1440 {
		return 0
	}
	r.initFromBinLen(lastHash, length)
	switch {
	case length > 1300:
		return int(r.next() % 31)
	case length > 900:
		return int(r.next() % 127)
	case length > 400:
		return int(r.next() % 521)
	}
	return int(r.next() % 1021)
}

func chainBRandLen(key []byte, overhead int) chainRandLen {
	var r xorshift128p
	r.initFromBin(key)
	mk := func(n uint64) []int {
		l := make([]int, 0, n)
		for ; n > 0; n-- {
			l = append(l, int(r.next()%2340%2040%1440))
		}
		sort.Ints(l)
		return l
	}
	list1 := mk(r.next()%8 + 4)
	list2 := mk(r.next()%16 + 8)
	return func(length int, lastHash []byte, r *xorshift128p) int {
		if length >= 1440 {
			return 0
		}
		r.initFromBinLen(lastHash, length)
		pos := sort.SearchInts(list1, length+overhead)
		final := pos + int(r.next()%uint64(len(list1)))
		if final < len(list1) {
			return list1[final] - length - overhead
		}
		pos = sort.SearchInts(list2, length+overhead)
		final = pos + int(r.next()%uint64(len(list2)))
		if final < len(list2) {
			return list2[final] - length - overhead
		}
		if final < pos+len(list2)-1 {
			return 0
		}
		switch {
		case length > 1300:
			return int(r.next() % 31)
		case length > 900:
			return int(r.next() % 127)
		case length > 400:
			return int(r.next() % 521)
		}
		return int(r.next() % 1021)
	}
}

func ssrAcceptChain(c *ssrCipherConn, br *bufio.Reader, proto string, users ssrUserMap) (net.Conn, *stats.UserEntry, error) {
	salt := strings.ToLower(proto)
	macKey := concatBytes(c.recvIV, c.key)
	hdr := make([]byte, 36)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, nil, err
	}
	lastClientHash := ssrHMAC(md5.New, macKey, hdr[:4])
	if !hmac.Equal(lastClientHash[:8], hdr[4:12]) {
		return nil, nil, errSSRAuth
	}
	uid := binary.LittleEndian.Uint32(hdr[12:16]) ^ binary.LittleEndian.Uint32(lastClientHash[8:12])
	su := users[uid]
	if su == nil {
		return nil, nil, errSSRAuth
	}
	userKey := su.raw
	lastServerHash := ssrHMAC(md5.New, userKey, hdr[12:32])
	if !hmac.Equal(lastServerHash[:4], hdr[32:36]) {
		return nil, nil, errSSRAuth
	}
	plain := decryptSSRAuthBlock(userKey, salt, hdr[16:32])
	if !ssrTimeOK(binary.LittleEndian.Uint32(plain[:4])) {
		return nil, nil, errSSRAuth
	}
	overhead := int(binary.LittleEndian.Uint16(plain[12:14]))
	randLen := chainRandLen(chainARandLen)
	if salt == "auth_chain_b" {
		randLen = chainBRandLen(c.key, overhead)
	}
	rc4Key := evpBytesToKey(base64.StdEncoding.EncodeToString(userKey)+base64.StdEncoding.EncodeToString(lastClientHash), 16)
	dec, _ := rc4.NewCipher(rc4Key)
	encr, _ := rc4.NewCipher(rc4Key)

	var randomClient, randomServer xorshift128p
	recvID := uint32(1)
	next := func() ([]byte, error) {
		var lh [2]byte
		if _, err := io.ReadFull(br, lh[:]); err != nil {
			return nil, err
		}
		dataLen := int(binary.LittleEndian.Uint16(lh[:]) ^ binary.LittleEndian.Uint16(lastClientHash[14:16]))
		rl := randLen(dataLen, lastClientHash, &randomClient)
		length := dataLen + rl
		if rl < 0 || length >= 4096 {
			return nil, errSSRFormat
		}
		p := make([]byte, length+4)
		copy(p, lh[:])
		if _, err := io.ReadFull(br, p[2:]); err != nil {
			return nil, err
		}
		hsh := ssrHMAC(md5.New, leKey(userKey, recvID), p[:length+2])
		if !hmac.Equal(hsh[:2], p[length+2:]) {
			return nil, errSSRAuth
		}
		lastClientHash = hsh
		recvID++
		pos := 2
		if dataLen > 0 && rl > 0 {
			pos += chainRandStart(rl, &randomClient)
		}
		d := p[pos : pos+dataLen]
		dec.XORKeyStream(d, d)
		return d, nil
	}

	packID := uint32(1)
	pack := func(out *bytes.Buffer, data []byte) {
		encr.XORKeyStream(data, data)
		rl := randLen(len(data), lastServerHash, &randomServer)
		start := out.Len()
		_ = binary.Write(out, binary.LittleEndian, uint16(len(data))^binary.LittleEndian.Uint16(lastServerHash[14:16]))
		pad := make([]byte, rl)
		_, _ = rand.Read(pad)
		if len(data) > 0 && rl > 0 {
			sp := chainRandStart(rl, &randomServer)
			out.Write(pad[:sp])
			out.Write(data)
			out.Write(pad[sp:])
		} else {
			out.Write(pad)
			out.Write(data)
		}
		lastServerHash = ssrHMAC(md5.New, leKey(userKey, packID), out.Bytes()[start:])
		packID++
		out.Write(lastServerHash[:2])
	}
	unit := 1400 - overhead
	if unit < 256 {
		unit = 256
	}
	sentFirst := false
	enc := func(b []byte) []byte {
		var out bytes.Buffer
		if !sentFirst {
			sentFirst = true
			n := len(b)
			if n > unit-2 {
				n = unit - 2
			}
			first := make([]byte, 2+n)
			binary.LittleEndian.PutUint16(first, 1500)
			copy(first[2:], b[:n])
			pack(&out, first)
			b = b[n:]
		}
		for len(b) > 0 {
			n := len(b)
			if n > unit {
				n = unit
			}
			pack(&out, append([]byte(nil), b[:n]...))
			b = b[n:]
		}
		return out.Bytes()
	}
	return &ssrProtoConn{Conn: c, r: &frameReader{next: next}, enc: enc}, su.user, nil
}
