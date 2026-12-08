//go:build loadtest

package protocol

// 20k-user load simulation. Run with:
//   go test -tags loadtest -run TestLoad20k -v -timeout 30m ./internal/protocol/
// Optional: LOAD_CPUPROFILE=/tmp/cpu.out LOAD_PROTO=vmess LOAD_SECS=5

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

const loadUsers = 20000

type loadUser struct {
	uuid  string
	uuidB [16]byte
	ss    string // base64 16-byte key (valid for both classic and 2022 aes-128-gcm)
	ssRaw [16]byte
}

func makeLoadUsers() ([]loadUser, []stats.SyncUserSpec) {
	us := make([]loadUser, loadUsers)
	specs := make([]stats.SyncUserSpec, loadUsers)
	for i := range us {
		_, _ = rand.Read(us[i].uuidB[:])
		us[i].uuidB[6] = us[i].uuidB[6]&0x0f | 0x40
		us[i].uuidB[8] = us[i].uuidB[8]&0x3f | 0x80
		h := hex.EncodeToString(us[i].uuidB[:])
		us[i].uuid = h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
		_, _ = rand.Read(us[i].ssRaw[:])
		us[i].ss = base64.StdEncoding.EncodeToString(us[i].ssRaw[:])
		specs[i] = stats.SyncUserSpec{ID: i + 1, UUIDOrPass: us[i].uuid, AltPasswd: us[i].ss, SpeedLimit: 100 << 17, DeviceLimit: 3}
	}
	return us, specs
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func heapMB() (heap, stack float64, gor int) {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return float64(ms.HeapInuse) / (1 << 20), float64(ms.StackInuse) / (1 << 20), runtime.NumGoroutine()
}

// clientHello builds the first flight for user u to 127.0.0.1:port carrying payload.
func clientHello(proto string, u *loadUser, port uint16, payload []byte) []byte {
	ip := []byte{127, 0, 0, 1}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	switch proto {
	case "trojan":
		sum := sha256.Sum224([]byte(u.ss))
		return []byte(hex.EncodeToString(sum[:]) + "\r\n\x01\x01" + string(ip) + string(pb[:]) + "\r\n" + string(payload))
	case "vless":
		var b bytes.Buffer
		b.WriteByte(0)
		b.Write(u.uuidB[:])
		b.Write([]byte{0, 1})
		b.Write(pb[:])
		b.WriteByte(1)
		b.Write(ip)
		b.Write(payload)
		return b.Bytes()
	case "vmess":
		var key, iv [16]byte
		_, _ = rand.Read(key[:])
		_, _ = rand.Read(iv[:])
		hdr := buildTestVMessAEADHdr(u.uuidB, key, iv, 0x01, 0x05, 0x01, "127.0.0.1", port)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(payload)))
		return append(append(hdr, l[:]...), payload...)
	case "ss-aes-128-gcm":
		cs, _ := parseSSCipher("aes-128-gcm")
		mk := evpBytesToKey(u.ss, 16)
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		var sk [32]byte
		deriveSSSubkey(cs, mk, salt, sk[:16])
		a, _ := cs.makeAEAD(sk[:16])
		plain := append(append(append([]byte{1}, ip...), pb[:]...), payload...)
		var n [12]byte
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(plain)))
		out := append([]byte{}, salt...)
		out = a.Seal(out, n[:], l[:], nil)
		n[0] = 1
		return a.Seal(out, n[:], plain, nil)
	case "ss2022":
		cs, _ := parseSSCipher("2022-blake3-aes-128-gcm")
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		var eih [16]byte
		blake3Hash("shadowsocks 2022 identity subkey", u.ssRaw[:], eih[:])
		var idMat [32]byte
		copy(idMat[:16], loadSrvKey[:])
		copy(idMat[16:], salt)
		var idSub [16]byte
		blake3DeriveKey("shadowsocks 2022 identity subkey", idMat[:], idSub[:])
		blk, _ := aes.NewCipher(idSub[:])
		var eihEnc [16]byte
		blk.Encrypt(eihEnc[:], eih[:])
		var sk [32]byte
		deriveSSSubkey(cs, u.ssRaw[:], salt, sk[:16])
		a, _ := cs.makeAEAD(sk[:16])
		vp := append(append(append(append([]byte{1}, ip...), pb[:]...), 0, 0), payload...)
		var fixed [11]byte
		binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(fixed[9:], uint16(len(vp)))
		var n [12]byte
		out := append(append([]byte{}, salt...), eihEnc[:]...)
		out = a.Seal(out, n[:], fixed[:], nil)
		n[0] = 1
		return a.Seal(out, n[:], vp, nil)
	}
	panic(proto)
}

var loadSrvKey [16]byte

func startLoadServer(t *testing.T, proto string, cfg *config.Config, tr *stats.Tracker, users []*stats.UserEntry) (string, func()) {
	spec := &panel.NodeSpec{ListenIP: "127.0.0.1", ServerPort: freeTCPPort(t), Network: "tcp", Protocol: proto}
	cipherName := ""
	switch proto {
	case "ss-aes-128-gcm":
		spec.Protocol, spec.Cipher = "shadowsocks", "aes-128-gcm"
	case "ss2022":
		spec.Protocol, spec.Cipher = "shadowsocks", "2022-blake3-aes-128-gcm"
		spec.ServerKey = base64.StdEncoding.EncodeToString(loadSrvKey[:])
	}
	cipherName = spec.Cipher
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForCipher(spec.Protocol, cipherName, users), acl.NewEngine(true, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.ServerPort)), srv.Close
}

func TestLoad20k(t *testing.T) {
	_, _ = rand.Read(loadSrvKey[:])
	secs := 4
	if v, _ := strconv.Atoi(os.Getenv("LOAD_SECS")); v > 0 {
		secs = v
	}
	if os.Getenv("LOAD_DEBUG") != "" {
		logger.SetLevel(logger.LevelDebug)
	}
	h0, s0, g0 := heapMB()
	cfg := config.Default()
	cfg.ForceCloseSSL = true
	if m := os.Getenv("LOAD_VMESS_MODE"); m != "" {
		cfg.VMessAuthMode = m
	}
	tr := stats.NewTracker(cfg)
	lus, specs := makeLoadUsers()

	t0, c0 := time.Now(), cpuTime()
	users, _, _, _ := tr.ReconcileUsers(specs)
	t.Logf("[sync] initial reconcile %d users: wall=%v cpu=%v", len(users), time.Since(t0), cpuTime()-c0)
	for k := 0; k < 3; k++ {
		for i := 0; i < 200; i++ { // 1% churn: speed changes
			specs[(k*997+i*89)%loadUsers].SpeedLimit = int64(50+k) << 17
		}
		t0, c0 = time.Now(), cpuTime()
		users, _, _, _ = tr.ReconcileUsers(specs)
		t.Logf("[sync] resync (1%% changed): wall=%v cpu=%v", time.Since(t0), cpuTime()-c0)
	}
	h1, _, _ := heapMB()
	t.Logf("[mem] tracker with %d users: heap +%.1f MiB", loadUsers, h1-h0)

	for _, p := range []string{"trojan", "vless", "vmess", "ss-aes-128-gcm", "ss2022"} {
		t0 = time.Now()
		idx := BuildUserIndexForCipher(map[string]string{"ss-aes-128-gcm": "shadowsocks", "ss2022": "shadowsocks"}[p]+map[bool]string{true: "", false: p}[p == "ss-aes-128-gcm" || p == "ss2022"], map[string]string{"ss-aes-128-gcm": "aes-128-gcm", "ss2022": "2022-blake3-aes-128-gcm"}[p], users)
		_ = idx
		t.Logf("[index] %-15s build: %v", p, time.Since(t0))
	}

	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	_ = echoHost

	protos := []string{"trojan", "vless", "vmess", "ss-aes-128-gcm", "ss2022"}
	if p := os.Getenv("LOAD_PROTO"); p != "" {
		protos = []string{p}
	}
	payload := []byte("hello-load-test-payload")
	for _, p := range protos {
		addr, stop := startLoadServer(t, p, cfg, tr, users)
		hb, _, _ := heapMB()
		var prof *os.File
		if f := os.Getenv("LOAD_CPUPROFILE"); f != "" {
			prof, _ = os.Create(f + "." + p)
			_ = pprof.StartCPUProfile(prof)
		}
		var ok, fail atomic.Int64
		deadline := time.Now().Add(time.Duration(secs) * time.Second)
		c0, t0 = cpuTime(), time.Now()
		var wg sync.WaitGroup
		for w := 0; w < 64; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				buf := make([]byte, 256)
				for i := w; time.Now().Before(deadline); i += 64 {
					u := &lus[(i*7919)%loadUsers]
					c, err := net.DialTimeout("tcp", addr, 3*time.Second)
					if err != nil {
						fail.Add(1)
						continue
					}
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					_, _ = c.Write(clientHello(p, u, echoPort, payload))
					if n, err := io.ReadAtLeast(c, buf, 1); err != nil || n == 0 {
						fail.Add(1)
					} else {
						ok.Add(1)
					}
					c.Close()
				}
			}(w)
		}
		wg.Wait()
		el, cpu := time.Since(t0), cpuTime()-c0
		if prof != nil {
			pprof.StopCPUProfile()
			prof.Close()
		}
		ha, _, _ := heapMB()
		if f := os.Getenv("LOAD_MEMPROFILE"); f != "" {
			if mf, err := os.Create(f + "." + p); err == nil {
				_ = pprof.WriteHeapProfile(mf)
				mf.Close()
			}
		}
		n := ok.Load()
		t.Logf("[conn] %-15s ok=%d fail=%d  %.0f conn/s  cpu/conn=%v (incl. client)  heap %.1f->%.1f MiB",
			p, n, fail.Load(), float64(n)/el.Seconds(), cpu/time.Duration(max(n, 1)), hb, ha)
		stop()
	}

	// Traffic accounting: every byte relayed for each of the 20k users must be reported exactly.
	for _, p := range []string{"trojan", "vless"} {
		addr, stop := startLoadServer(t, p, cfg, tr, users)
		tr.HarvestTraffic(0) // discard earlier phases
		perUser := map[int]int64{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 128)
		for i := 0; i < loadUsers; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				msg := bytes.Repeat([]byte{'x'}, 100+i%900)
				c, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = c.Write(clientHello(p, &lus[i], echoPort, msg))
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(c, got); err != nil {
					t.Errorf("user %d: %v", i+1, err)
					return
				}
				mu.Lock()
				perUser[i+1] = int64(len(msg))
				mu.Unlock()
			}(i)
		}
		wg.Wait()
		stop()
		time.Sleep(500 * time.Millisecond)
		var bad int
		seen := map[int]bool{}
		for _, d := range tr.HarvestTraffic(0) {
			seen[d.UserID] = true
			if d.Upload != perUser[d.UserID] || d.Download != perUser[d.UserID] {
				if bad < 5 {
					t.Errorf("%s user %d: reported up=%d down=%d, want %d each", p, d.UserID, d.Upload, d.Download, perUser[d.UserID])
				}
				bad++
			}
		}
		if len(seen) != len(perUser) || bad > 0 {
			t.Fatalf("%s traffic mismatch: %d users reported of %d, %d wrong", p, len(seen), len(perUser), bad)
		}
		t.Logf("[traffic] %-7s %d users: every user's upload/download reported exactly", p, len(perUser))
	}

	// Concurrent idle connections: memory per live proxied connection.
	held := 3000
	if v, _ := strconv.Atoi(os.Getenv("LOAD_HOLD")); v > 0 {
		held = v
	}
	for _, p := range []string{"trojan", "vless", "vmess", "ss2022"} {
		addr, stop := startLoadServer(t, p, cfg, tr, users)
		hb, sb, gb := heapMB()
		conns := make([]net.Conn, 0, held)
		buf := make([]byte, 256)
		for i := 0; i < held; i++ {
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Fatalf("%s hold dial %d: %v", p, i, err)
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = c.Write(clientHello(p, &lus[i%loadUsers], echoPort, payload))
			if _, err := io.ReadAtLeast(c, buf, 1); err != nil {
				t.Fatalf("%s hold read %d: %v", p, i, err)
			}
			conns = append(conns, c)
		}
		ha, sa, ga := heapMB()
		t.Logf("[hold] %-7s %d live conns: heap +%.1f MiB stack +%.1f MiB goroutines +%d  => %.1f KiB/conn",
			p, held, ha-hb, sa-sb, ga-gb, (ha-hb+sa-sb)*1024/float64(held))
		for _, c := range conns {
			c.Close()
		}
		stop()
		time.Sleep(300 * time.Millisecond)
	}

	t0, c0 = time.Now(), cpuTime()
	for i, u := range users {
		u.AddUpload(int64(1000 + i))
		u.AddDownload(int64(5000 + i))
	}
	d := tr.HarvestTraffic(0)
	t.Logf("[stats] harvest %d deltas: wall=%v", len(d), time.Since(t0))
	t0 = time.Now()
	am := tr.SnapshotAliveMap()
	t.Logf("[stats] alive snapshot (%d users): wall=%v", len(am), time.Since(t0))
	t0 = time.Now()
	tr.TickDynamicSpeedLimit()
	t.Logf("[stats] dynamic limit tick: wall=%v", time.Since(t0))
	h, s, g := heapMB()
	t.Logf("[mem] end: heap %.1f MiB stack %.1f MiB goroutines %d (start %.1f/%.1f/%d)", h, s, g, h0, s0, g0)
	_ = fmt.Sprint
}
