package daemon

import (
	"time"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/scandetect"
)

// newScanDetector builds the process-wide node-scanner detector. Nodes on other
// servers are seen through the same Redis that the global IP limit uses.
func newScanDetector(cfg *config.Config) *scandetect.Detector {
	sc := scandetect.Config{
		Enable:       cfg.ScanDetectEnable,
		MinNodes:     cfg.ScanDetectMinNodes,
		Window:       time.Duration(cfg.ScanDetectWindow) * time.Second,
		MaxCV:        cfg.ScanDetectMaxCV,
		BanTime:      time.Duration(cfg.ScanDetectBanTime) * time.Second,
		LogOnly:      cfg.ScanDetectLogOnly,
		ProbeGroups:  scandetect.ParseProbeGroups(cfg.ScanDetectDomains),
		ExcludeUsers: map[int]bool{},
	}
	for _, u := range cfg.ScanDetectExclude {
		sc.ExcludeUsers[u] = true
	}
	var store scandetect.Store
	if cfg.RedisIPLimitAddr != "" {
		store = &scandetect.RedisStore{Addr: cfg.RedisIPLimitAddr, Password: cfg.RedisIPLimitPassword, DB: cfg.RedisIPLimitDB, TLS: cfg.RedisIPLimitTLS}
	}
	d := scandetect.New(sc, store)
	if sc.Enable {
		where := "this process only (set redis_addr to share across servers)"
		if store != nil {
			where = "redis " + cfg.RedisIPLimitAddr
		}
		logger.Infof("scan detection on: min_nodes=%d window=%s ban=%s log_only=%v store=%s",
			d.Config().MinNodes, d.Config().Window, d.Config().BanTime, sc.LogOnly, where)
	}
	return d
}
