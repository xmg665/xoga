package diag

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestDiagServerFallbackFetchAndSave(t *testing.T) {
	// Occupy a port and ask Listen to fall back past it.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err := Listen(busy.Addr().String()); err == nil {
		t.Fatal("explicit busy address should fail, not fall back")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go Serve(ln, "/etc/xoga/test.conf", "9.9.9")
	addr := ln.Addr().String()

	s, err := Fetch(addr, true)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != "9.9.9" || s.Config != "/etc/xoga/test.conf" || s.Goroutines == 0 || s.Alloc == 0 {
		t.Fatalf("bad summary: %+v", s)
	}
	dir := t.TempDir()
	files, err := SaveProfiles(addr, dir, "1")
	if err != nil || len(files) != 2 {
		t.Fatalf("save: %v %v", files, err)
	}
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil || st.Size() == 0 {
			t.Fatalf("empty profile %s", filepath.Base(f))
		}
	}
}

func TestDiagDisabledAndLoopback(t *testing.T) {
	for _, v := range []string{"off", "OFF", "false", "none", "0"} {
		if !Disabled(v) {
			t.Fatalf("%q should disable", v)
		}
	}
	if Disabled("") || Disabled("127.0.0.1:6060") {
		t.Fatal("empty/addr must not disable")
	}
	if !IsLoopback("127.0.0.1:6060") || !IsLoopback("[::1]:6060") || IsLoopback("0.0.0.0:6060") {
		t.Fatal("loopback detection wrong")
	}
}
