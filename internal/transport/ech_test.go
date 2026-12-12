package transport

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"net"
	"testing"

	"github.com/xmg665/xoga/internal/config"
)

func TestECHServerAcceptsEncryptedClientHello(t *testing.T) {
	cfgPem, keyPem, err := GenerateECHKeyPair("cover.example")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.CertMode = "self"
	cfg.ECHServerKeys = keyPem
	tp, err := BuildTLSConfig(cfg, "secret.example")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(cfgPem))
	if block == nil || block.Type != "ECH CONFIGS" {
		t.Fatal("bad client ECH config pem")
	}
	c1, c2 := net.Pipe()
	done := make(chan tls.ConnectionState, 1)
	go func() {
		srv := tls.Server(c2, tp.Config())
		_ = srv.Handshake()
		done <- srv.ConnectionState()
		srv.Close()
	}()
	cli := tls.Client(c1, &tls.Config{
		ServerName:                     "secret.example",
		InsecureSkipVerify:             true,
		EncryptedClientHelloConfigList: block.Bytes,
		MinVersion:                     tls.VersionTLS13,
	})
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	st := <-done
	if !st.ECHAccepted || st.ServerName != "secret.example" {
		t.Fatalf("ECH not accepted: accepted=%v sni=%q", st.ECHAccepted, st.ServerName)
	}
	if !cli.ConnectionState().ECHAccepted {
		t.Fatal("client did not see ECH accepted")
	}
	cli.Close()

	// The "\n"-escaped one-line form (as written in xoga.conf) loads too.
	if _, err := LoadECHKeys(string(escapeNL(keyPem))); err != nil {
		t.Fatal(err)
	}
	// heki style: base64 of the raw keyset.
	blk, _ := pem.Decode([]byte(keyPem))
	if ks, err := LoadECHKeys(base64.StdEncoding.EncodeToString(blk.Bytes)); err != nil || len(ks) != 1 {
		t.Fatalf("base64 keyset: %v", err)
	}
	if _, err := LoadECHKeys("not-a-key"); err == nil {
		t.Fatal("garbage must fail")
	}
}

func escapeNL(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, '\\', 'n')
		} else {
			out = append(out, s[i])
		}
	}
	return out
}
