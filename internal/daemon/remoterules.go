package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/logger"
)

const remoteRuleMaxBytes = 4 << 20

// remoteRule mirrors a rules file (blockList, whiteList, routes.toml, dns.yml) from a URL into
// a local cache file. The ACL engine and DNS resolver already hot-reload files by mtime, so
// they simply read the cache; a failed download keeps the last good copy.
type remoteRule struct {
	name  string
	url   string
	cache string
}

func remoteCacheDir(cfg *config.Config) string {
	if cfg.RawPath != "" {
		return filepath.Dir(cfg.RawPath)
	}
	return config.DefaultConfigDir
}

// setupRemoteRules points cfg's rule paths at cache files for every *_url option, performs the
// first download (falling back to the existing cache, then to the local file) and returns the
// rules to keep refreshing.
func setupRemoteRules(cfg *config.Config, cli *http.Client) []remoteRule {
	dir := remoteCacheDir(cfg)
	var out []remoteRule
	add := func(name, url string, path *string) {
		if url == "" {
			return
		}
		r := remoteRule{name: name, url: url, cache: filepath.Join(dir, "."+name+".remote")}
		if err := r.fetch(cli); err != nil {
			logger.Warnf("remote %s %s: %v", name, url, err)
			if _, statErr := os.Stat(r.cache); statErr != nil {
				// No cached copy yet: start from the local file so the node is never left without rules.
				if b, rerr := os.ReadFile(*path); rerr == nil {
					_ = writeFileAtomic(r.cache, b)
				}
			}
		}
		*path = r.cache
		out = append(out, r)
	}
	add("blockList", cfg.BlockListURL, &cfg.BlockListPath)
	add("whiteList", cfg.WhiteListURL, &cfg.WhiteListPath)
	add("routes.toml", cfg.RoutesURL, &cfg.RoutesPath)
	if cfg.DNSConfigURL != "" {
		add("dns.yml", cfg.DNSConfigURL, &cfg.DNSConfigPath)
		cfg.DNSConfigURL = "" // the resolver now hot-reloads the cache file instead
	}
	return out
}

func (r remoteRule) fetch(cli *http.Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, remoteRuleMaxBytes+1))
	if err != nil {
		return err
	}
	if len(b) > remoteRuleMaxBytes {
		return errors.New("larger than 4 MiB")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return errors.New("empty response")
	}
	if old, err := os.ReadFile(r.cache); err == nil && bytes.Equal(old, b) {
		return nil
	}
	return writeFileAtomic(r.cache, b)
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func refreshRemoteRules(ctx context.Context, rules []remoteRule, every time.Duration, cli *http.Client) {
	if len(rules) == 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, r := range rules {
				if err := r.fetch(cli); err != nil {
					logger.Debugf("remote %s refresh failed (keeping previous rules): %v", r.name, err)
				}
			}
		}
	}
}
