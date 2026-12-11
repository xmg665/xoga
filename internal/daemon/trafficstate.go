package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/stats"
)

// Unsent traffic is written to disk whenever a report to the panel fails, and reloaded on start,
// so a crash, restart or long panel outage never loses users' traffic. The file always holds the
// cumulative unsent amount (failed batches are rolled back into the counters and resent with the
// next batch), and is removed after the next successful report.

func (w *nodeWorker) trafficStatePath() string {
	dir := strings.TrimSpace(w.cfg.TrafficStateDir)
	if strings.EqualFold(dir, "false") || strings.EqualFold(dir, "off") {
		return ""
	}
	if dir == "" {
		if w.cfg.RawPath == "" {
			return "" // no config file (tests, embedded use): nowhere sensible to write
		}
		dir = filepath.Dir(w.cfg.RawPath)
	}
	return filepath.Join(dir, "traffic-pending-node-"+strconv.Itoa(w.nodeID)+".json")
}

func (w *nodeWorker) saveUnsentTraffic(batch []stats.TrafficDelta) {
	p := w.trafficStatePath()
	if p == "" || len(batch) == 0 {
		return
	}
	b, err := json.Marshal(batch)
	if err == nil {
		err = writeFileAtomic(p, b)
	}
	if err != nil {
		logger.Warnf("[node %d] cannot save unsent traffic to %s: %v", w.nodeID, p, err)
	}
}

func (w *nodeWorker) clearUnsentTraffic() {
	if !w.unsentOnDisk {
		return
	}
	if p := w.trafficStatePath(); p != "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warnf("[node %d] cannot remove %s: %v", w.nodeID, p, err)
			return
		}
	}
	w.unsentOnDisk = false
}

// restoreUnsentTraffic queues traffic saved by a previous run for the next report.
func (w *nodeWorker) restoreUnsentTraffic() {
	p := w.trafficStatePath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var batch []stats.TrafficDelta
	if err := json.Unmarshal(b, &batch); err != nil {
		logger.Warnf("[node %d] ignoring unreadable %s: %v", w.nodeID, p, err)
		return
	}
	var up, down int64
	for _, d := range batch {
		up += d.Upload
		down += d.Download
	}
	w.tracker.RollbackTraffic(batch)
	w.unsentOnDisk = true
	logger.Infof("[node %d] restored unsent traffic from previous run: %d users, up=%d down=%d bytes", w.nodeID, len(batch), up, down)
}
