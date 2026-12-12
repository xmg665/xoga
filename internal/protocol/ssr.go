package protocol

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// ShadowsocksR, single port multi-user (SSPanel "mu" mode). TCP only.
//
//	raw conn -> obfs -> stream cipher -> protocol (uid auth) -> SS address -> relay
type ssrState struct {
	ci     ssrCipherInfo
	key    []byte
	proto  string
	obfs   string
	users  atomic.Pointer[ssrUserMap]
	inited bool
}

func (s *Server) ssrSettings() (method, password, proto, obfs string) {
	method = firstNonEmpty(s.cfg.SSRMethod, s.spec.SSRMethod, s.spec.Cipher)
	password = firstNonEmpty(s.cfg.SSRPassword, s.spec.SSRPassword)
	proto = strings.ToLower(firstNonEmpty(s.cfg.SSRProtocol, s.spec.SSRProtocol, "auth_aes128_md5"))
	obfs = strings.ToLower(firstNonEmpty(s.cfg.SSRObfs, s.spec.SSRObfs, "plain"))
	return
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func (s *Server) initSSR() error {
	if s.spec.Protocol != "ssr" {
		return nil
	}
	method, password, proto, obfs := s.ssrSettings()
	if strings.Contains(method, "gcm") || strings.Contains(method, "poly1305") || method == "" {
		method = "none"
	}
	ci, err := lookupSSRCipher(method)
	if err != nil {
		return err
	}
	switch proto {
	case "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b":
	default:
		return errors.New("ssr: unsupported protocol " + proto + " (supported: auth_aes128_md5, auth_aes128_sha1, auth_chain_a, auth_chain_b)")
	}
	switch obfs {
	case "plain", "none", "origin", "http_simple", "http_post", "simple_obfs_http", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth":
	default:
		return errors.New("ssr: unsupported obfs " + obfs + " (supported: plain, http_simple, http_post, tls1.2_ticket_auth)")
	}
	if password == "" && ci.ivLen > 0 {
		return errors.New("ssr: ssr_password is required for method " + method)
	}
	st := &ssrState{ci: ci, key: evpBytesToKey(password, ci.keyLen), proto: proto, obfs: obfs, inited: true}
	m := buildSSRUsers(s.userIdx.Load())
	st.users.Store(&m)
	s.ssr = st
	return nil
}

func (s *Server) syncSSRUsers(idx *UserIndex) {
	if s.ssr == nil {
		return
	}
	m := buildSSRUsers(idx)
	s.ssr.users.Store(&m)
}

func (s *Server) handleSSR(conn net.Conn) {
	st := s.ssr
	if st == nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	oc, err := ssrAcceptObfs(conn, st.obfs, st.key)
	if err != nil {
		s.noteAuthFailure(conn)
		drainProbe(conn)
		return
	}
	cc := &ssrCipherConn{Conn: oc, ci: st.ci, key: st.key}
	pc, user, err := ssrAcceptProtocol(cc, st.proto, *st.users.Load())
	if err != nil || user == nil || user.IsDisabled() {
		s.noteAuthFailure(conn)
		drainProbe(conn)
		return
	}
	if len(cc.recvIV) > 0 && s.replay.CheckAndMark(cc.recvIV) {
		drainProbe(conn)
		return
	}
	var atyp [1]byte
	if _, err := io.ReadFull(pc, atyp[:]); err != nil {
		return
	}
	host, port, err := parseSOCKS5AddrWithAtyp(pc, atyp[0]&0x0f)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.connectAndRelay(pc, user, host, port, nil)
}
