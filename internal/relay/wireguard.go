package relay

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/dns"
	"github.com/xmg665/xoga/internal/logger"
)

// WireGuard outbound (heki `type="wireguard"` in routes.toml / panel
// custom_outbounds): a userspace wireguard-go device on a gVisor netstack,
// shared by every connection that uses the same key pair, closed after
// wgIdleClose without connections.

const wgIdleClose = 5 * time.Minute

type wgTunnel struct {
	key      string
	dev      *device.Device
	tnet     *netstack.Net
	has4     bool
	has6     bool
	addr4    netip.Addr
	addr6    netip.Addr
	dns      bool
	active   atomic.Int64
	lastUsed atomic.Int64
}

var (
	wgMu      sync.Mutex
	wgTunnels = map[string]*wgTunnel{}
	wgJanitor sync.Once
)

func wgKeyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		if h, herr := hex.DecodeString(strings.TrimSpace(b64)); herr == nil && len(h) == 32 {
			return hex.EncodeToString(h), nil
		}
		return "", fmt.Errorf("invalid wireguard key %q", b64)
	}
	return hex.EncodeToString(b), nil
}

// ParseWGReserved accepts "1,2,3" or a 3-byte base64 string.
func ParseWGReserved(v string) ([3]byte, bool) {
	var r [3]byte
	v = strings.TrimSpace(strings.Trim(v, "[]"))
	if v == "" {
		return r, false
	}
	if parts := strings.Split(v, ","); len(parts) == 3 {
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				return r, false
			}
			r[i] = byte(n)
		}
		return r, true
	}
	if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == 3 {
		copy(r[:], b)
		return r, true
	}
	return r, false
}

func wgParseAddrs(v string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if pf, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pf.Addr())
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("invalid wireguard address %q", p)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("wireguard address is required")
	}
	return out, nil
}

func wgCacheKey(o acl.OutboundNode) string {
	return strings.Join([]string{o.WGPrivateKey, o.WGPublicKey, o.WGPreSharedKey, o.Server, strconv.Itoa(o.Port),
		o.WGAddress, o.WGReserved, strconv.Itoa(o.WGMTU), o.WGDNS, strconv.Itoa(o.WGKeepalive)}, "|")
}

func getWGTunnel(ctx context.Context, o acl.OutboundNode, resolver *dns.Resolver) (*wgTunnel, error) {
	key := wgCacheKey(o)
	wgMu.Lock()
	if t, ok := wgTunnels[key]; ok {
		wgMu.Unlock()
		return t, nil
	}
	wgMu.Unlock()

	t, err := newWGTunnel(ctx, o, resolver)
	if err != nil {
		return nil, err
	}
	wgMu.Lock()
	if existing, ok := wgTunnels[key]; ok {
		wgMu.Unlock()
		t.dev.Close()
		return existing, nil
	}
	wgTunnels[key] = t
	wgMu.Unlock()
	wgJanitor.Do(func() { go wgJanitorLoop() })
	return t, nil
}

func newWGTunnel(ctx context.Context, o acl.OutboundNode, resolver *dns.Resolver) (*wgTunnel, error) {
	priv, err := wgKeyHex(o.WGPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private_key: %w", err)
	}
	pub, err := wgKeyHex(o.WGPublicKey)
	if err != nil {
		return nil, fmt.Errorf("public_key: %w", err)
	}
	addrs, err := wgParseAddrs(o.WGAddress)
	if err != nil {
		return nil, err
	}
	if o.Server == "" || o.Port <= 0 {
		return nil, errors.New("wireguard server and port are required")
	}
	var dnsAddrs []netip.Addr
	for _, d := range strings.Split(o.WGDNS, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	mtu := o.WGMTU
	if mtu <= 0 {
		mtu = 1420
	}

	host := strings.Trim(o.Server, "[]")
	ep, err := netip.ParseAddr(host)
	if err != nil {
		if resolver == nil {
			ips, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lerr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve wireguard server %s: %v", host, lerr)
			}
			ep = ips[0]
		} else if ep, err = resolver.Resolve(ctx, host, dns.StrategyIPv4First, false); err != nil {
			return nil, fmt.Errorf("resolve wireguard server %s: %w", host, err)
		}
	}
	ep = ep.Unmap()

	tdev, tnet, err := netstack.CreateNetTUN(addrs, dnsAddrs, mtu)
	if err != nil {
		return nil, err
	}
	var bind conn.Bind = conn.NewDefaultBind()
	if r, ok := ParseWGReserved(o.WGReserved); ok {
		bind = &wgReservedBind{Bind: bind, reserved: r}
	}
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelSilent, ""))
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "public_key=%s\n", pub)
	if o.WGPreSharedKey != "" {
		psk, err := wgKeyHex(o.WGPreSharedKey)
		if err != nil {
			dev.Close()
			return nil, fmt.Errorf("pre_shared_key: %w", err)
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", netip.AddrPortFrom(ep, uint16(o.Port)).String())
	if o.WGKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", o.WGKeepalive)
	}
	b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	t := &wgTunnel{key: wgCacheKey(o), dev: dev, tnet: tnet, dns: len(dnsAddrs) > 0}
	for _, a := range addrs {
		if a.Is4() && !t.has4 {
			t.has4, t.addr4 = true, a
		} else if a.Is6() && !t.has6 {
			t.has6, t.addr6 = true, a
		}
	}
	t.lastUsed.Store(time.Now().UnixNano())
	logger.Infof("WireGuard outbound up: endpoint=%s address=%s mtu=%d", netip.AddrPortFrom(ep, uint16(o.Port)), o.WGAddress, mtu)
	return t, nil
}

func wgJanitorLoop() {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	for range tk.C {
		cutoff := time.Now().Add(-wgIdleClose).UnixNano()
		var idle []*wgTunnel
		wgMu.Lock()
		for k, t := range wgTunnels {
			if t.active.Load() == 0 && t.lastUsed.Load() < cutoff {
				delete(wgTunnels, k)
				idle = append(idle, t)
			}
		}
		wgMu.Unlock()
		for _, t := range idle {
			t.dev.Close()
			logger.Debugf("WireGuard outbound closed after idle")
		}
	}
}

// strategy returns the DNS strategy matching the tunnel's address families.
func (t *wgTunnel) strategy() dns.Strategy {
	switch {
	case t.has4 && !t.has6:
		return dns.StrategyIPv4Only
	case t.has6 && !t.has4:
		return dns.StrategyIPv6Only
	}
	return dns.StrategyIPv4First
}

func (t *wgTunnel) resolve(ctx context.Context, host string, resolver *dns.Resolver) (netip.Addr, error) {
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	if t.dns {
		addrs, err := t.tnet.LookupContextHost(ctx, host)
		if err != nil {
			return netip.Addr{}, err
		}
		var fallback netip.Addr
		for _, s := range addrs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			a = a.Unmap()
			if (a.Is4() && t.has4) || (a.Is6() && t.has6) {
				if a.Is4() || !t.has4 {
					return a, nil
				}
				if !fallback.IsValid() {
					fallback = a
				}
			}
		}
		if fallback.IsValid() {
			return fallback, nil
		}
		return netip.Addr{}, fmt.Errorf("no usable address for %s in wireguard tunnel", host)
	}
	if resolver == nil {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.Addr{}, err
		}
		for _, a := range ips {
			a = a.Unmap()
			if (a.Is4() && t.has4) || (a.Is6() && t.has6) {
				return a, nil
			}
		}
		return netip.Addr{}, fmt.Errorf("no usable address for %s in wireguard tunnel", host)
	}
	a, err := resolver.Resolve(ctx, host, t.strategy(), true)
	return a.Unmap(), err
}

func dialNodeWireGuard(ctx context.Context, out acl.OutboundNode, route acl.OutboundTarget, host string, port uint16, resolver *dns.Resolver, timeout time.Duration) (net.Conn, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	t, err := getWGTunnel(ctx, out, resolver)
	if err != nil {
		return nil, err
	}
	ip, err := t.resolve(ctx, host, resolver)
	if err != nil {
		return nil, err
	}
	if !route.AllowResolvedIP(ip) {
		return nil, errors.New("resolved IP blocked by ACL/private-IP policy")
	}
	if (ip.Is4() && !t.has4) || (ip.Is6() && !t.has6) {
		return nil, fmt.Errorf("wireguard tunnel has no %s address for %s", map[bool]string{true: "IPv4", false: "IPv6"}[ip.Is4()], ip)
	}
	c, err := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, port))
	if err != nil {
		return nil, err
	}
	t.active.Add(1)
	t.lastUsed.Store(time.Now().UnixNano())
	return &wgConn{Conn: c, t: t}, nil
}

// dialWireGuardUDP opens a UDP socket inside the tunnel.
func dialWireGuardUDP(ctx context.Context, out acl.OutboundNode, preferIPv6 bool, resolver *dns.Resolver) (net.PacketConn, error) {
	t, err := getWGTunnel(ctx, out, resolver)
	if err != nil {
		return nil, err
	}
	var laddr netip.AddrPort
	if preferIPv6 {
		if !t.has6 {
			return nil, errors.New("wireguard tunnel has no IPv6 address")
		}
		laddr = netip.AddrPortFrom(t.addr6, 0)
	} else {
		if !t.has4 {
			return nil, errors.New("wireguard tunnel has no IPv4 address")
		}
		laddr = netip.AddrPortFrom(t.addr4, 0)
	}
	pc, err := t.tnet.ListenUDPAddrPort(laddr)
	if err != nil {
		return nil, err
	}
	t.active.Add(1)
	t.lastUsed.Store(time.Now().UnixNano())
	return &wgPacketConn{UDPConn: pc, t: t}, nil
}

// WGStrategy reports the DNS strategy for a WireGuard outbound's address list.
func WGStrategy(o acl.OutboundNode) (dns.Strategy, bool) {
	addrs, err := wgParseAddrs(o.WGAddress)
	if err != nil {
		return dns.StrategyIPv4First, false
	}
	t := &wgTunnel{}
	for _, a := range addrs {
		if a.Is4() {
			t.has4 = true
		} else {
			t.has6 = true
		}
	}
	return t.strategy(), true
}

type wgConn struct {
	net.Conn
	t    *wgTunnel
	once sync.Once
}

func (c *wgConn) Close() error {
	c.once.Do(func() {
		c.t.active.Add(-1)
		c.t.lastUsed.Store(time.Now().UnixNano())
	})
	return c.Conn.Close()
}

type wgPacketConn struct {
	*gonet.UDPConn
	t    *wgTunnel
	once sync.Once
}

func (c *wgPacketConn) Close() error {
	c.once.Do(func() {
		c.t.active.Add(-1)
		c.t.lastUsed.Store(time.Now().UnixNano())
	})
	return c.UDPConn.Close()
}

// wgReservedBind writes the 3 reserved header bytes (Cloudflare WARP client id)
// on every outgoing packet and clears them on receive.
type wgReservedBind struct {
	conn.Bind
	reserved [3]byte
}

func (b *wgReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		fn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] > 3 {
					packets[j][1], packets[j][2], packets[j][3] = 0, 0, 0
				}
			}
			return n, err
		}
	}
	return wrapped, p, nil
}

func (b *wgReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, buf := range bufs {
		if len(buf) > 3 {
			copy(buf[1:4], b.reserved[:])
		}
	}
	return b.Bind.Send(bufs, ep)
}
