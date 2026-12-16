package scandetect

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- memory store: nodes inside one xoga process ----

type memStore struct {
	mu     sync.Mutex
	visits map[int]map[int]Visit
	exp    map[int]time.Time
	bans   map[int]time.Time
}

func NewMemoryStore() Store {
	return &memStore{visits: map[int]map[int]Visit{}, exp: map[int]time.Time{}, bans: map[int]time.Time{}}
}

func (m *memStore) Put(uid, node int, v Visit, ttl time.Duration) (map[int]Visit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for u, e := range m.exp { // cheap enough: entries only appear on probe traffic
		if now.After(e) {
			delete(m.visits, u)
			delete(m.exp, u)
		}
	}
	mv := m.visits[uid]
	if mv == nil {
		mv = map[int]Visit{}
		m.visits[uid] = mv
	}
	mv[node] = v
	m.exp[uid] = now.Add(ttl)
	out := make(map[int]Visit, len(mv))
	for k, x := range mv {
		out[k] = x
	}
	return out, nil
}

func (m *memStore) Ban(uid int, until time.Time) error {
	m.mu.Lock()
	m.bans[uid] = until
	m.mu.Unlock()
	return nil
}

func (m *memStore) Bans() (map[int]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int]time.Time, len(m.bans))
	for k, v := range m.bans {
		out[k] = v
	}
	return out, nil
}

// ---- Redis store: nodes on different servers ----
//
//	xoga:scan:{uid}   hash  node -> "first:hits:other"   (expires after the window)
//	xoga:scanban      zset  uid scored by ban-until unix time

type RedisStore struct {
	Addr, Password string
	DB             int
	TLS            bool

	mu   sync.Mutex
	conn net.Conn
	br   *bufio.Reader
}

func (r *RedisStore) dial() error {
	d := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 45 * time.Second}
	var c net.Conn
	var err error
	if r.TLS {
		c, err = tls.DialWithDialer(d, "tcp", r.Addr, &tls.Config{MinVersion: tls.VersionTLS12})
	} else {
		c, err = d.Dial("tcp", r.Addr)
	}
	if err != nil {
		return err
	}
	r.conn, r.br = c, bufio.NewReader(c)
	if r.Password != "" {
		if _, err := r.cmdLocked([]string{"AUTH", r.Password}); err != nil {
			r.closeLocked()
			return err
		}
	}
	if r.DB > 0 {
		if _, err := r.cmdLocked([]string{"SELECT", strconv.Itoa(r.DB)}); err != nil {
			r.closeLocked()
			return err
		}
	}
	return nil
}

func (r *RedisStore) closeLocked() {
	if r.conn != nil {
		_ = r.conn.Close()
	}
	r.conn, r.br = nil, nil
}

// do runs commands as one pipeline and returns each reply; it redials once.
func (r *RedisStore) do(cmds ...[]string) ([]any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if r.conn == nil {
			if err := r.dial(); err != nil {
				return nil, err
			}
		}
		out, err := r.pipeLocked(cmds)
		if err == nil {
			return out, nil
		}
		var re redisErr
		if errors.As(err, &re) {
			return nil, err
		}
		r.closeLocked()
	}
	return nil, errors.New("redis: request failed after reconnect")
}

func (r *RedisStore) cmdLocked(cmd []string) (any, error) {
	out, err := r.pipeLocked([][]string{cmd})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

func (r *RedisStore) pipeLocked(cmds [][]string) ([]any, error) {
	_ = r.conn.SetDeadline(time.Now().Add(3 * time.Second))
	var sb strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&sb, "*%d\r\n", len(c))
		for _, a := range c {
			fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
		}
	}
	if _, err := io.WriteString(r.conn, sb.String()); err != nil {
		return nil, err
	}
	out := make([]any, len(cmds))
	var firstErr error
	for i := range cmds {
		v, err := readReply(r.br)
		if err != nil {
			var re redisErr
			if !errors.As(err, &re) {
				return nil, err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		out[i] = v
	}
	return out, firstErr
}

type redisErr string

func (e redisErr) Error() string { return "redis: " + string(e) }

func readReply(br *bufio.Reader) (any, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("redis: empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, redisErr(line[1:])
	case ':':
		n, _ := strconv.ParseInt(line[1:], 10, 64)
		return n, nil
	case '$':
		n, _ := strconv.Atoi(line[1:])
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, _ := strconv.Atoi(line[1:])
		if n < 0 {
			return nil, nil
		}
		arr := make([]any, n)
		for i := range arr {
			v, err := readReply(br)
			if err != nil {
				return nil, err
			}
			arr[i] = v
		}
		return arr, nil
	}
	return nil, errors.New("redis: bad reply " + line)
}

func encodeVisit(v Visit) string {
	b := func(x bool) string {
		if x {
			return "1"
		}
		return "0"
	}
	return strconv.FormatInt(v.First, 10) + ":" + strconv.Itoa(int(v.Hits)) + ":" + b(v.Other)
}

func decodeVisit(s string) (Visit, bool) {
	p := strings.Split(s, ":")
	if len(p) != 3 {
		return Visit{}, false
	}
	f, err := strconv.ParseInt(p[0], 10, 64)
	if err != nil {
		return Visit{}, false
	}
	h, _ := strconv.Atoi(p[1])
	return Visit{First: f, Hits: uint8(h), Other: p[2] == "1"}, true
}

func (r *RedisStore) Put(uid, node int, v Visit, ttl time.Duration) (map[int]Visit, error) {
	k := "xoga:scan:" + strconv.Itoa(uid)
	sec := strconv.Itoa(int(ttl/time.Second) + 60)
	out, err := r.do(
		[]string{"HSET", k, strconv.Itoa(node), encodeVisit(v)},
		[]string{"EXPIRE", k, sec},
		[]string{"HGETALL", k},
	)
	if err != nil {
		return nil, err
	}
	arr, _ := out[2].([]any)
	res := make(map[int]Visit, len(arr)/2)
	for i := 0; i+1 < len(arr); i += 2 {
		ks, _ := arr[i].(string)
		vs, _ := arr[i+1].(string)
		n, err := strconv.Atoi(ks)
		if err != nil {
			continue
		}
		if x, ok := decodeVisit(vs); ok {
			res[n] = x
		}
	}
	return res, nil
}

func (r *RedisStore) Ban(uid int, until time.Time) error {
	_, err := r.do([]string{"ZADD", "xoga:scanban", strconv.FormatInt(until.Unix(), 10), strconv.Itoa(uid)})
	return err
}

func (r *RedisStore) Bans() (map[int]time.Time, error) {
	now := strconv.FormatInt(time.Now().Unix(), 10)
	out, err := r.do(
		[]string{"ZREMRANGEBYSCORE", "xoga:scanban", "-inf", now},
		[]string{"ZRANGEBYSCORE", "xoga:scanban", now, "+inf", "WITHSCORES"},
	)
	if err != nil {
		return nil, err
	}
	arr, _ := out[1].([]any)
	res := make(map[int]time.Time, len(arr)/2)
	for i := 0; i+1 < len(arr); i += 2 {
		us, _ := arr[i].(string)
		ss, _ := arr[i+1].(string)
		uid, err1 := strconv.Atoi(us)
		ts, err2 := strconv.ParseFloat(ss, 64)
		if err1 == nil && err2 == nil {
			res[uid] = time.Unix(int64(ts), 0)
		}
	}
	return res, nil
}

// Unban removes a ban (used by `xoga scan-unban`).
func (r *RedisStore) Unban(uid int) error {
	_, err := r.do([]string{"ZREM", "xoga:scanban", strconv.Itoa(uid)}, []string{"DEL", "xoga:scan:" + strconv.Itoa(uid)})
	return err
}
