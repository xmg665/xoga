package protocol

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
)

// localIPSet caches this host's interface addresses so auto_out_ip only binds to IPs that are
// really local (a PROXY-protocol or relay "local" address may belong to another machine).
type localIPSet struct {
	mu      sync.Mutex
	ips     atomic.Pointer[map[netip.Addr]struct{}]
	expires atomic.Int64
}

var hostLocalIPs localIPSet

func (l *localIPSet) has(ip netip.Addr) bool {
	now := time.Now().Unix()
	if m := l.ips.Load(); m != nil && now < l.expires.Load() {
		_, ok := (*m)[ip]
		return ok
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := l.ips.Load(); m != nil && now < l.expires.Load() {
		_, ok := (*m)[ip]
		return ok
	}
	m := map[netip.Addr]struct{}{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if pn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(pn.IP); ok {
					m[ip.Unmap()] = struct{}{}
				}
			}
		}
	}
	l.ips.Store(&m)
	l.expires.Store(now + 60)
	_, ok := m[ip]
	return ok
}

// applyAutoOutIP implements auto_out_ip ("源进源出"): a direct connection leaves from the same
// local IP the client connected to. Explicit route outbounds (routes.toml listen/proxy) win.
func (s *Server) applyAutoOutIP(route acl.OutboundTarget, local net.Addr) acl.OutboundTarget {
	if !s.cfg.AutoOutIP || route.Action != acl.ActionDirect || len(route.Outbounds) > 0 || local == nil {
		return route
	}
	ap, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return route
	}
	ip := ap.Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || !hostLocalIPs.has(ip) {
		return route
	}
	out := acl.OutboundNode{Type: "direct", SoftBind: true}
	if ip.Is4() {
		out.ListenIPv4 = ip.String()
	} else {
		out.ListenIPv6 = ip.String()
	}
	route.Outbounds = []acl.OutboundNode{out}
	return route
}
