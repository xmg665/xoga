package protocol

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// ssParallelMinUsers is the user count below which a sequential key search is cheaper than
// starting goroutines.
const ssParallelMinUsers = 256

func (s *Server) ssSearchWorkers() int {
	if n := s.cfg.SSDecryptConcurrency; n > 0 {
		return n
	}
	return min(runtime.NumCPU(), 8)
}

// parallelFind returns the lowest-effort index i in [0,n) for which try(i) is true, or -1.
// Classic Shadowsocks (and SS2022 without EIH) carry no user identifier, so a new connection
// must be tried against every key; splitting the scan across cores cuts the handshake latency
// on nodes with thousands of users. try must be safe for concurrent use.
func parallelFind(n, workers int, try func(i int) bool) int {
	if workers <= 1 || n < ssParallelMinUsers {
		for i := 0; i < n; i++ {
			if try(i) {
				return i
			}
		}
		return -1
	}
	workers = min(workers, n/64+1)
	var found atomic.Int64
	found.Store(-1)
	var wg sync.WaitGroup
	chunk := (n + workers - 1) / workers
	for lo := 0; lo < n; lo += chunk {
		hi := min(lo+chunk, n)
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			for i := lo; i < hi; i++ {
				if i&31 == 0 && found.Load() >= 0 {
					return
				}
				if try(i) {
					found.CompareAndSwap(-1, int64(i))
					return
				}
			}
		}(lo, hi)
	}
	wg.Wait()
	return int(found.Load())
}
