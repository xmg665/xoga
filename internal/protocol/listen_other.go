//go:build !linux

package protocol

import (
	"context"
	"net"
	"time"
)

func listenTCP(ctx context.Context, addr string, mptcp bool) (net.Listener, error) {
	lc := net.ListenConfig{
		KeepAlive: 45 * time.Second,
	}
	if mptcp {
		lc.SetMultipathTCP(true)
	}
	return lc.Listen(ctx, "tcp", addr)
}
