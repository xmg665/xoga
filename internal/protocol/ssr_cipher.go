package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/chacha20"
)

// ShadowsocksR stream ciphers (IV prefixed, EVP_BytesToKey keys).

type ssrCipherInfo struct {
	keyLen, ivLen int
	newStream     func(key, iv []byte, decrypt bool) (cipher.Stream, error)
}

func aesCFB(key, iv []byte, decrypt bool) (cipher.Stream, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if decrypt {
		return cipher.NewCFBDecrypter(b, iv), nil //nolint:staticcheck // SSR wire format
	}
	return cipher.NewCFBEncrypter(b, iv), nil //nolint:staticcheck // SSR wire format
}

func aesCTR(key, iv []byte, _ bool) (cipher.Stream, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(b, iv), nil
}

func rc4MD5(key, iv []byte, _ bool) (cipher.Stream, error) {
	h := md5.New()
	h.Write(key)
	h.Write(iv)
	return rc4.NewCipher(h.Sum(nil))
}

func chacha20IETF(key, iv []byte, _ bool) (cipher.Stream, error) {
	return chacha20.NewUnauthenticatedCipher(key, iv)
}

type noneStream struct{}

func (noneStream) XORKeyStream(dst, src []byte) { copy(dst, src) }

var ssrCiphers = map[string]ssrCipherInfo{
	"aes-128-cfb":   {16, 16, aesCFB},
	"aes-192-cfb":   {24, 16, aesCFB},
	"aes-256-cfb":   {32, 16, aesCFB},
	"aes-128-ctr":   {16, 16, aesCTR},
	"aes-192-ctr":   {24, 16, aesCTR},
	"aes-256-ctr":   {32, 16, aesCTR},
	"rc4-md5":       {16, 16, rc4MD5},
	"rc4-md5-6":     {16, 6, rc4MD5},
	"chacha20-ietf": {32, 12, chacha20IETF},
	"none":          {16, 0, func([]byte, []byte, bool) (cipher.Stream, error) { return noneStream{}, nil }},
	"plain":         {16, 0, func([]byte, []byte, bool) (cipher.Stream, error) { return noneStream{}, nil }},
	"dummy":         {16, 0, func([]byte, []byte, bool) (cipher.Stream, error) { return noneStream{}, nil }},
}

func lookupSSRCipher(name string) (ssrCipherInfo, error) {
	ci, ok := ssrCiphers[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return ci, fmt.Errorf("unsupported SSR method %q", name)
	}
	return ci, nil
}

// ssrCipherConn decrypts what it reads and encrypts what it writes.
type ssrCipherConn struct {
	net.Conn
	ci     ssrCipherInfo
	key    []byte
	recvIV []byte
	dec    cipher.Stream
	enc    cipher.Stream
	sendIV []byte
	ivSent bool
}

func (c *ssrCipherConn) Read(b []byte) (int, error) {
	if c.dec == nil {
		iv := make([]byte, c.ci.ivLen)
		if _, err := io.ReadFull(c.Conn, iv); err != nil {
			return 0, err
		}
		s, err := c.ci.newStream(c.key, iv, true)
		if err != nil {
			return 0, err
		}
		c.recvIV, c.dec = iv, s
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.dec.XORKeyStream(b[:n], b[:n])
	}
	return n, err
}

// initSend picks the send IV; a client calls it early because its protocol
// layer needs the IV before the first write.
func (c *ssrCipherConn) initSend() error {
	if c.enc != nil {
		return nil
	}
	iv := make([]byte, c.ci.ivLen)
	_, _ = rand.Read(iv)
	s, err := c.ci.newStream(c.key, iv, false)
	if err != nil {
		return err
	}
	c.sendIV, c.enc = iv, s
	return nil
}

func (c *ssrCipherConn) Write(b []byte) (int, error) {
	if err := c.initSend(); err != nil {
		return 0, err
	}
	var out []byte
	if !c.ivSent {
		c.ivSent = true
		out = make([]byte, len(c.sendIV)+len(b))
		copy(out, c.sendIV)
		c.enc.XORKeyStream(out[len(c.sendIV):], b)
	} else {
		out = make([]byte, len(b))
		c.enc.XORKeyStream(out, b)
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}
