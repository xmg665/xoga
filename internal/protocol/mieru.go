package protocol

import (
	"encoding/base64"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	mierulog "github.com/enfein/mieru/v3/apis/log"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mieruproto "github.com/enfein/mieru/v3/pkg/protocol"
	"google.golang.org/protobuf/proto"

	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/relay"
)

// Mieru inbound (heki server_type=mieru) on top of the upstream mieru mux.
// Users are name=UUID, password=UUID (Xboard); the user list is swapped
// atomically on every panel sync, so no restart is needed.

const (
	socks5CmdConnect   = 1
	socks5CmdAssociate = 3
)

func init() {
	mierulog.SetLevel("FATAL")
}

func (s *Server) startMieru(listenIP string, port int) error {
	transport := strings.ToUpper(strings.TrimSpace(s.cfg.MieruTransport))
	if transport == "" {
		transport = strings.ToUpper(s.spec.MieruTransport)
	}
	proto_ := pb.TransportProtocol_TCP
	if transport == "UDP" {
		proto_ = pb.TransportProtocol_UDP
	}
	binding := &pb.PortBinding{Protocol: proto_.Enum()}
	if s.spec.MieruPortRange != "" {
		binding.PortRange = proto.String(s.spec.MieruPortRange)
	} else {
		binding.Port = proto.Int32(int32(port))
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(listenIP, []*pb.PortBinding{binding}, 1400)
	if err != nil {
		return fmt.Errorf("mieru endpoints: %w", err)
	}

	mux := mieruproto.NewMux(false)
	tpRaw := s.spec.MieruTrafficPattern
	if tpRaw == "" {
		tpRaw = s.cfg.MieruTrafficPattern
	}
	var tp *pb.TrafficPattern
	if tpRaw != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tpRaw))
		if err != nil {
			return fmt.Errorf("mieru_traffic_pattern: %w", err)
		}
		tp = &pb.TrafficPattern{}
		if err := proto.Unmarshal(b, tp); err != nil {
			return fmt.Errorf("mieru_traffic_pattern: %w", err)
		}
	}
	tpc, err := trafficpattern.NewConfig(tp)
	if err != nil {
		return fmt.Errorf("mieru traffic pattern: %w", err)
	}
	mux.SetTrafficPattern(tpc).
		SetServerUserHintIsMandatory(s.cfg.MieruUserHintMandatory).
		SetServerTCPIdleTimeout(time.Duration(s.cfg.MieruTCPIdleSec) * time.Second)
	s.mieru = mux
	s.syncMieruUsers(s.userIdx.Load())
	mux.SetEndpoints(endpoints)
	if err := mux.Start(); err != nil {
		s.mieru = nil
		return fmt.Errorf("start mieru: %w", err)
	}
	s.wg.Add(1)
	go s.acceptMieruLoop(mux)
	logger.Infof("Inbound started: node=%d protocol=mieru addr=%s transport=%s", s.cfg.NodeID, net.JoinHostPort(listenIP, strconv.Itoa(port)), proto_.String())
	return nil
}

// syncMieruUsers registers every user as name=UUID, password=UUID.
func (s *Server) syncMieruUsers(idx *UserIndex) {
	if s.mieru == nil || idx == nil {
		return
	}
	users := make(map[string]*pb.User, len(idx.Users))
	for _, u := range idx.Users {
		if u == nil || u.IsDisabled() {
			continue
		}
		cred := u.UUID
		if cred == "" {
			cred = u.Passwd
		}
		if cred == "" {
			continue
		}
		users[cred] = &pb.User{Name: proto.String(cred), Password: proto.String(cred)}
	}
	// Skip unchanged lists: swapping the registry drops its decrypt cache.
	h := fnv.New64a()
	keys := make([]string, 0, len(users))
	for k := range users {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum64()
	if sum == s.mieruUsersSum.Load() && len(users) > 0 {
		return
	}
	s.mieruUsersSum.Store(sum)
	if len(users) == 0 {
		// The mux refuses to run without users; keep a random placeholder.
		users["xoga-placeholder"] = &pb.User{Name: proto.String("xoga-placeholder"), Password: proto.String(strconv.FormatInt(time.Now().UnixNano(), 36))}
	}
	s.mieru.SetServerUsers(users)
}

func (s *Server) acceptMieruLoop(mux *mieruproto.Mux) {
	defer s.wg.Done()
	for {
		conn, err := mux.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go s.handleMieruConn(conn)
	}
}

func (s *Server) handleMieruConn(conn net.Conn) {
	cid := s.trackConn(conn)
	if cid == 0 {
		_ = conn.Close()
		return
	}
	defer func() {
		s.untrackConn(cid)
		_ = conn.Close()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	req := &model.Request{}
	if err := req.ReadFromSocks5(conn); err != nil {
		logger.Debugf("mieru: read request: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	uc, ok := conn.(apicommon.UserContext)
	if !ok {
		logger.Debugf("mieru: conn %T has no user context", conn)
		return
	}
	// The session's user is known once its first segment was decrypted.
	user := s.userIdx.Load().LookupPassword(uc.UserName())
	if user == nil || user.IsDisabled() {
		logger.Debugf("mieru: unknown user %q", uc.UserName())
		return
	}
	switch req.Command {
	case socks5CmdConnect:
		host := req.DstAddr.FQDN
		if host == "" && req.DstAddr.IP != nil {
			host = req.DstAddr.IP.String()
		}
		port := req.DstAddr.Port
		if host == "" || port <= 0 || port > 65535 {
			_ = model.WriteSocks5Response(conn, 8, model.AddrSpec{IP: net.IPv4zero}) // address type not supported
			return
		}
		// Mieru clients wait for the SOCKS5 reply before sending data.
		if err := model.WriteSocks5Response(conn, 0, model.AddrSpec{IP: net.IPv4zero}); err != nil {
			return
		}
		s.connectAndRelay(conn, user, host, uint16(port), nil)
	case socks5CmdAssociate:
		clientIP := relay.ExtractClientIP(conn.RemoteAddr())
		connID, err := user.AcquireSession(clientIP, s.tracker.IPTTLSeconds(), s.tracker.RedisLimiter(), conn)
		if err != nil {
			return
		}
		defer user.ReleaseSession(connID)
		if err := model.WriteSocks5Response(conn, 0, model.AddrSpec{IP: net.IPv4zero}); err != nil {
			return
		}
		pc := apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(conn), apicommon.UDPAssociateReadFromFQDN{})
		s.relayUDPSession(&mieruUDPSide{pc: pc, conn: conn}, user)
	default:
		_ = model.WriteSocks5Response(conn, 7, model.AddrSpec{IP: net.IPv4zero}) // command not supported
	}
}

type mieruUDPSide struct {
	pc   *apicommon.UDPAssociateWrapper
	conn net.Conn
}

func (m *mieruUDPSide) readPacket(b []byte) (int, string, uint16, error) {
	n, addr, err := m.pc.ReadFrom(b)
	if err != nil {
		return 0, "", 0, err
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return n, a.IP.String(), uint16(a.Port), nil
	case model.NetAddrSpec:
		host := a.FQDN
		if host == "" && a.IP != nil {
			host = a.IP.String()
		}
		return n, host, uint16(a.Port), nil
	case *model.NetAddrSpec:
		host := a.FQDN
		if host == "" && a.IP != nil {
			host = a.IP.String()
		}
		return n, host, uint16(a.Port), nil
	}
	return 0, "", 0, fmt.Errorf("unexpected mieru UDP address %T", addr)
}

func (m *mieruUDPSide) writePacket(data []byte, src *net.UDPAddr) error {
	_, err := m.pc.WriteTo(data, src)
	return err
}
func (m *mieruUDPSide) SetReadDeadline(t time.Time) error { return m.conn.SetReadDeadline(t) }
func (m *mieruUDPSide) Close() error                      { return m.conn.Close() }
