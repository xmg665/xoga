package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"io"
	"testing"

	"golang.org/x/crypto/hkdf"
)

// A busy node (hundreds of thousands of handshakes per window) must never flag fresh tokens
// as replays, while true replays are always caught.
func TestReplayFilterNoFalsePositivesUnderLoad(t *testing.T) {
	var f replayFilter
	const n = 400000
	toks := make([][16]byte, n)
	for i := range toks {
		_, _ = rand.Read(toks[i][:])
		if f.CheckAndMark(toks[i][:]) {
			t.Fatalf("fresh token %d flagged as replay", i)
		}
	}
	for i := n - 1000; i < n; i++ {
		if !f.CheckAndMark(toks[i][:]) {
			t.Fatalf("replayed token %d not detected", i)
		}
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	if f.CheckAndMark(salt) || !f.CheckAndMark(salt) {
		t.Fatal("32-byte salt replay handling wrong")
	}
}

func BenchmarkReplayFilter(b *testing.B) {
	var f replayFilter
	b.RunParallel(func(pb *testing.PB) {
		var tok [16]byte
		_, _ = rand.Read(tok[:])
		for pb.Next() {
			tok[0]++
			if tok[0] == 0 {
				tok[1]++
			}
			f.CheckAndMark(tok[:])
		}
	})
}

func TestSSHKDFMatchesReference(t *testing.T) {
	for _, n := range []int{16, 32} {
		for i := 0; i < 200; i++ {
			mk := make([]byte, n)
			salt := make([]byte, n)
			_, _ = rand.Read(mk)
			_, _ = rand.Read(salt)
			want := make([]byte, n)
			_, _ = io.ReadFull(hkdf.New(sha1.New, mk, salt, []byte("ss-subkey")), want)
			got := make([]byte, n)
			ssHKDFSHA1(mk, salt, got)
			if !bytes.Equal(got, want) {
				t.Fatalf("len %d: got %x want %x", n, got, want)
			}
		}
	}
}
