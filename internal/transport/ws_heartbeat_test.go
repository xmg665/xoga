package transport

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestWSHeartbeatSendsPingWhenIdle(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wc, err := AcceptWebSocketWithOptions(c, WSAcceptOptions{ExpectedPath: "/ws", Heartbeat: 150 * time.Millisecond})
		if err != nil {
			c.Close()
			return
		}
		got <- wc
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	wc := <-got
	defer wc.Close()

	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 2)
	start := time.Now()
	if _, err := io.ReadFull(br, hdr); err != nil {
		t.Fatalf("no ping: %v", err)
	}
	if hdr[0] != 0x89 || hdr[1] != 0 {
		t.Fatalf("expected empty ping frame, got %x", hdr)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("ping took %v", el)
	}
	// After Close no more pings are sent.
	wc.Close()
	time.Sleep(400 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _ := br.Read(make([]byte, 16)); n > 0 {
		t.Fatal("ping after close")
	}
}
