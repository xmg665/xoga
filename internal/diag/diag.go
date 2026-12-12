// Package diag runs the localhost diagnostic server (pprof plus a memory
// summary) and the client side used by `xoga diag`.
package diag

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DefaultAddr is the default diagnostic listen address (same as heki).
const DefaultAddr = "127.0.0.1:6060"

// fallbackPorts is how many following ports are tried when the default
// port is taken, so several instances on one host each get a server.
const fallbackPorts = 10

var startTime = time.Now()

// Disabled reports whether a pprof_addr value turns the server off.
func Disabled(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "off", "none", "false", "0", "disable", "disabled", "no":
		return true
	}
	return false
}

// Summary is the memory snapshot served at /debug/xoga/mem.
type Summary struct {
	PID          int     `json:"pid"`
	Config       string  `json:"config"`
	Version      string  `json:"version"`
	UptimeSec    int64   `json:"uptime_sec"`
	RSSBytes     uint64  `json:"rss_bytes"`
	Goroutines   int     `json:"goroutines"`
	Alloc        uint64  `json:"alloc"`
	TotalAlloc   uint64  `json:"total_alloc"`
	Sys          uint64  `json:"sys"`
	HeapInuse    uint64  `json:"heap_inuse"`
	HeapIdle     uint64  `json:"heap_idle"`
	HeapReleased uint64  `json:"heap_released"`
	HeapObjects  uint64  `json:"heap_objects"`
	StackInuse   uint64  `json:"stack_inuse"`
	NumGC        uint32  `json:"num_gc"`
	GCCPUPercent float64 `json:"gc_cpu_percent"`
	NextGC       uint64  `json:"next_gc"`
}

// Snapshot collects the current Summary.
func Snapshot(configPath, version string) Summary {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return Summary{
		PID:          os.Getpid(),
		Config:       configPath,
		Version:      version,
		UptimeSec:    int64(time.Since(startTime).Seconds()),
		RSSBytes:     readRSS(),
		Goroutines:   runtime.NumGoroutine(),
		Alloc:        m.Alloc,
		TotalAlloc:   m.TotalAlloc,
		Sys:          m.Sys,
		HeapInuse:    m.HeapInuse,
		HeapIdle:     m.HeapIdle,
		HeapReleased: m.HeapReleased,
		HeapObjects:  m.HeapObjects,
		StackInuse:   m.StackInuse,
		NumGC:        m.NumGC,
		GCCPUPercent: m.GCCPUFraction * 100,
		NextGC:       m.NextGC,
	}
}

// readRSS returns the resident set size on Linux, 0 elsewhere.
func readRSS() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				return kb * 1024
			}
		}
	}
	return 0
}

// Handler returns the diagnostic mux: /debug/pprof/* and /debug/xoga/mem.
func Handler(configPath, version string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("/debug/xoga/mem", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("gc") == "1" {
			runtime.GC()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Snapshot(configPath, version))
	})
	return mux
}

// Listen binds the diagnostic server. With an explicit addr only that
// address is tried; with the default it falls back to the next ports.
func Listen(addr string) (net.Listener, error) {
	explicit := strings.TrimSpace(addr) != ""
	if !explicit {
		addr = DefaultAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err == nil || explicit {
		return ln, err
	}
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	for i := 1; i <= fallbackPorts; i++ {
		if ln, err2 := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port+i))); err2 == nil {
			return ln, nil
		}
	}
	return nil, err
}

// IsLoopback reports whether a listen address only accepts local clients.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Serve runs the diagnostic server on ln until it fails.
func Serve(ln net.Listener, configPath, version string) error {
	srv := &http.Server{Handler: Handler(configPath, version), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}

// ---- client side (xoga diag) ----

// Candidates lists the addresses `xoga diag` probes when none is given.
func Candidates() []string {
	out := make([]string, 0, fallbackPorts+1)
	for i := 0; i <= fallbackPorts; i++ {
		out = append(out, "127.0.0.1:"+strconv.Itoa(6060+i))
	}
	return out
}

var client = &http.Client{Timeout: 5 * time.Second}

// Fetch reads the memory summary from one diagnostic server.
func Fetch(addr string, gc bool) (Summary, error) {
	var s Summary
	u := "http://" + addr + "/debug/xoga/mem"
	if gc {
		u += "?gc=1"
	}
	resp, err := client.Get(u)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return s, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&s)
	return s, err
}

// SaveProfiles writes heap and goroutine profiles from addr into dir and
// returns the written file paths.
func SaveProfiles(addr, dir, tag string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	items := []struct{ path, name string }{
		{"/debug/pprof/heap", "heap-" + tag + ".pb.gz"},
		{"/debug/pprof/goroutine?debug=2", "goroutine-" + tag + ".txt"},
	}
	var files []string
	var errs []error
	for _, it := range items {
		resp, err := client.Get("http://" + addr + it.path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p := filepath.Join(dir, it.name)
		f, err := os.Create(p)
		if err == nil {
			_, err = io.Copy(f, io.LimitReader(resp.Body, 256<<20))
			_ = f.Close()
		}
		resp.Body.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		files = append(files, p)
	}
	return files, errors.Join(errs...)
}

// HumanBytes formats a byte count as MiB with one decimal.
func HumanBytes(n uint64) string {
	return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
}
