package relay

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/xmg665/xoga/internal/acl"
)

func wgKeyPair(t *testing.T) (priv, pub string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// startWGPeer runs a wireguard-go "server" on a netstack with tunnel IP
// 10.66.0.1 and returns its UDP port plus the netstack for listeners.
func startWGPeer(t *testing.T, srvPriv, cliPub string, reserved *[3]byte) (int, *netstack.Net) {
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	var bind conn.Bind = conn.NewStdNetBind()
	if reserved != nil {
		bind = &wgReservedBind{Bind: bind, reserved: *reserved}
	}
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelSilent, ""))
	pk, _ := base64.StdEncoding.DecodeString(srvPriv)
	cp, _ := base64.StdEncoding.DecodeString(cliPub)
	// find a free UDP port
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.66.0.2/32\n", hex.EncodeToString(pk), port, hex.EncodeToString(cp))
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	return port, tnet
}

func TestWireGuardOutboundTCPAndUDP(t *testing.T) {
	for _, withReserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("reserved=%v", withReserved), func(t *testing.T) {
			srvPriv, srvPub := wgKeyPair(t)
			cliPriv, cliPub := wgKeyPair(t)
			var res *[3]byte
			resStr := ""
			if withReserved {
				res = &[3]byte{1, 2, 3}
				resStr = "1,2,3"
			}
			port, snet := startWGPeer(t, srvPriv, cliPub, res)

			ln, err := snet.ListenTCPAddrPort(netip.MustParseAddrPort("10.66.0.1:8080"))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
			upc, err := snet.ListenUDPAddrPort(netip.MustParseAddrPort("10.66.0.1:5353"))
			if err != nil {
				t.Fatal(err)
			}
			defer upc.Close()
			go func() {
				b := make([]byte, 2048)
				for {
					n, a, err := upc.ReadFrom(b)
					if err != nil {
						return
					}
					_, _ = upc.WriteTo(b[:n], a)
				}
			}()

			out := acl.OutboundNode{Type: "wireguard", Server: "127.0.0.1", Port: port, WGPrivateKey: cliPriv,
				WGPublicKey: srvPub, WGAddress: "10.66.0.2/32", WGReserved: resStr, WGKeepalive: 5}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := dialNodeWireGuard(ctx, out, acl.OutboundTarget{}, "10.66.0.1", 8080, nil, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("hello through wireguard")
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
				t.Fatalf("tcp echo: %q %v", got, err)
			}
			_ = c.Close()

			pc, err := dialWireGuardUDP(ctx, out, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			if _, err := pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(10, 66, 0, 1), Port: 5353}); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 64)
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, err := pc.ReadFrom(b)
			if err != nil || string(b[:n]) != "ping" {
				t.Fatalf("udp echo: %q %v", b[:n], err)
			}
			// IPv4-only tunnel refuses IPv6 sockets.
			if _, err := dialWireGuardUDP(ctx, out, true, nil); err == nil {
				t.Fatal("ipv6 socket on ipv4-only tunnel must fail")
			}
		})
	}
}

func TestParseWGReservedAndAddressKV(t *testing.T) {
	if r, ok := ParseWGReserved("1,2,3"); !ok || r != [3]byte{1, 2, 3} {
		t.Fatal("csv reserved")
	}
	if r, ok := ParseWGReserved(base64.StdEncoding.EncodeToString([]byte{9, 8, 7})); !ok || r != [3]byte{9, 8, 7} {
		t.Fatal("base64 reserved")
	}
	if _, ok := ParseWGReserved("1,2"); ok {
		t.Fatal("bad reserved must fail")
	}
}
