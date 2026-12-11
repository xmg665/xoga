package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/stats"
)

func TestRemoteRulesDownloadCacheAndFallback(t *testing.T) {
	var body atomic.Value
	body.Store("domain:first.example\n")
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.RawPath = filepath.Join(dir, "xoga.conf")
	cfg.BlockListPath = filepath.Join(dir, "blockList")
	cfg.BlockListURL = srv.URL + "/block"
	rules := setupRemoteRules(cfg, srv.Client())
	if len(rules) != 1 || cfg.BlockListPath != filepath.Join(dir, ".blockList.remote") {
		t.Fatalf("rules=%d path=%s", len(rules), cfg.BlockListPath)
	}
	if b, _ := os.ReadFile(cfg.BlockListPath); string(b) != "domain:first.example\n" {
		t.Fatalf("cache = %q", b)
	}
	body.Store("domain:second.example\n")
	if err := rules[0].fetch(srv.Client()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg.BlockListPath); string(b) != "domain:second.example\n" {
		t.Fatalf("refreshed cache = %q", b)
	}
	fail.Store(true)
	if err := rules[0].fetch(srv.Client()); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if b, _ := os.ReadFile(cfg.BlockListPath); string(b) != "domain:second.example\n" {
		t.Fatalf("failed refresh must keep the last good copy, got %q", b)
	}

	// Remote down at first start, no cache yet: the local file is used.
	dir2 := t.TempDir()
	cfg2 := config.Default()
	cfg2.RawPath = filepath.Join(dir2, "xoga.conf")
	cfg2.RoutesPath = filepath.Join(dir2, "routes.toml")
	_ = os.WriteFile(cfg2.RoutesPath, []byte("enable=true\n"), 0o600)
	cfg2.RoutesURL = srv.URL + "/routes"
	setupRemoteRules(cfg2, srv.Client())
	if b, _ := os.ReadFile(cfg2.RoutesPath); string(b) != "enable=true\n" {
		t.Fatalf("expected local routes as fallback, got %q", b)
	}
}

func TestUnsentTrafficSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.NodeID = 9
	cfg.RawPath = filepath.Join(dir, "xoga.conf")

	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "b831381d-6324-4d53-ad4f-8cda48b30811"}})
	users[0].AddUpload(5000)
	users[0].AddDownload(7000)
	down := &fakePanelClient{pushTrafficFn: func(context.Context, []stats.TrafficDelta) error { return errors.New("panel down") }}
	w := &nodeWorker{nodeID: 9, cfg: cfg, client: down, tracker: tr}
	w.pushToPanel(context.Background())
	if _, err := os.Stat(w.trafficStatePath()); err != nil {
		t.Fatalf("unsent traffic not saved: %v", err)
	}

	// "Restart": a fresh tracker restores the file and reports it once.
	up := &fakePanelClient{}
	w2 := &nodeWorker{nodeID: 9, cfg: cfg, client: up, tracker: stats.NewTracker(cfg)}
	w2.restoreUnsentTraffic()
	w2.pushToPanel(context.Background())
	if up.pushedUp != 5000 || up.pushedDown != 7000 {
		t.Fatalf("restored traffic pushed up=%d down=%d, want 5000/7000", up.pushedUp, up.pushedDown)
	}
	if _, err := os.Stat(w2.trafficStatePath()); !os.IsNotExist(err) {
		t.Fatalf("state file should be removed after a successful report (err=%v)", err)
	}
	w2.pushToPanel(context.Background())
	if up.pushedUp != 5000 {
		t.Fatalf("traffic reported twice: up=%d", up.pushedUp)
	}
}
