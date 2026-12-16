package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDetectKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "xoga.conf")
	_ = os.WriteFile(p, []byte("scan_detect_enable=true\nscan_detect_min_nodes=12   # c\nscan_detect_window=6h\nscan_detect_max_cv=0.5\nscan_detect_ban_time=1h\nscan_detect_log_only=true\nscan_detect_exclude_users=3,5\nscan_detect_domains=google.com|youtube.com\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ScanDetectEnable || c.ScanDetectMinNodes != 12 || c.ScanDetectWindow != 21600 || c.ScanDetectMaxCV != 0.5 ||
		c.ScanDetectBanTime != 3600 || !c.ScanDetectLogOnly || len(c.ScanDetectExclude) != 2 || c.ScanDetectDomains != "google.com|youtube.com" {
		t.Fatalf("%+v", c)
	}
	if Default().ScanDetectEnable {
		t.Fatal("scan detection must be off by default")
	}
}
