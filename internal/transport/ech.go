package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"os"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// ECH (Encrypted Client Hello) server keys use the sing-box / heki "ECH KEYS" PEM format:
// repeated {uint16-prefixed X25519 private key, uint16-prefixed ECHConfig}. The matching client
// "ECH CONFIGS" PEM goes into the client's tls.ech.config (or a DNS HTTPS record).

// LoadECHKeys accepts the PEM text itself (with real or "\n"-escaped newlines) or a file path.
func LoadECHKeys(v string) ([]tls.EncryptedClientHelloKey, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	var data []byte
	if strings.Contains(v, "-----BEGIN") {
		data = []byte(strings.ReplaceAll(v, `\n`, "\n"))
	} else {
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, err
		}
		data = b
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "ECH KEYS" {
		return nil, errors.New("invalid ECH keys: expected an \"ECH KEYS\" PEM block")
	}
	s := cryptobyte.String(block.Bytes)
	var keys []tls.EncryptedClientHelloKey
	for !s.Empty() {
		var priv, cfg cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&priv) || !s.ReadUint16LengthPrefixed(&cfg) {
			return nil, errors.New("invalid ECH keys: truncated")
		}
		keys = append(keys, tls.EncryptedClientHelloKey{Config: []byte(cfg), PrivateKey: []byte(priv), SendAsRetry: true})
	}
	if len(keys) == 0 {
		return nil, errors.New("invalid ECH keys: empty")
	}
	return keys, nil
}

// GenerateECHKeyPair returns (client "ECH CONFIGS" PEM, server "ECH KEYS" PEM) for publicName.
func GenerateECHKeyPair(publicName string) (string, string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16(0xfe0d) // ECH extension version
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)       // config id
		b.AddUint16(0x0020) // DHKEM(X25519, HKDF-SHA256)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(k.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, aead := range []uint16{1, 2, 3} { // AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
				b.AddUint16(1) // HKDF-SHA256
				b.AddUint16(aead)
			}
		})
		b.AddUint8(0) // maximum name length
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0) // extensions
	})
	echCfg, err := b.Bytes()
	if err != nil {
		return "", "", err
	}
	cl := cryptobyte.NewBuilder(nil)
	cl.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(echCfg) })
	list, err := cl.Bytes()
	if err != nil {
		return "", "", err
	}
	kb := cryptobyte.NewBuilder(nil)
	kb.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(k.Bytes()) })
	kb.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(echCfg) })
	keys, err := kb.Bytes()
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: list})),
		string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: keys})), nil
}
