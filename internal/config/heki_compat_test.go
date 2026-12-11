package config

import "testing"

func TestHekiCompatibleKeys(t *testing.T) {
	c := Default()
	for k, v := range map[string]string{
		"listen": "all", "auto_out_ip": "true", "mptcp": "true", "ws_heartbeat": "30",
		"ss_decrypt_concurrency": "6", "vmess_aead_invalid_access_enable": "true",
		"ss_invalid_access_count": "5", "anytls_invalid_access_duration": "90",
		"invalid_access_forbidden_time": "1200", "user_ip_limit_cidr_prefix_v6": "64",
		"block_list_url": "https://x/b", "routes_url": "https://x/r", "dns_rules_url": "https://x/d",
		"tcp_timeout": "10", "udp_timeout": "3", "force_vmess_aead": "true",
		"hysteria_up_mbps": "500", "hysteria_masquerade": "https://bing.com",
		"submit_traffic_min_traffic": "10",
	} {
		c.ApplyKV(k, v)
	}
	if c.ListenIP != "" || !c.AutoOutIP || !c.MPTCP || c.WSHeartbeat != 30 || c.SSDecryptConcurrency != 6 {
		t.Fatalf("basic keys: %+v", c)
	}
	if !c.InvalidAccessEnable || c.InvalidAccessCount != 5 || c.InvalidAccessWindow != 90 || c.InvalidAccessBanSec != 1200 {
		t.Fatal("invalid_access keys not applied")
	}
	if c.IPLimitPrefixV6 != 64 || c.IPLimitPrefixV4 != 32 {
		t.Fatal("ip prefix")
	}
	if c.BlockListURL == "" || c.RoutesURL == "" || c.DNSConfigURL != "https://x/d" {
		t.Fatal("remote urls")
	}
	if c.ConnIdleSec != 600 || c.UDPIdleSec != 180 || c.VMessAuthMode != "aead" || c.Hy2UpMbps != 500 || c.Hy2Masquerade == "" || c.SubmitMinTrafficKB != 10 {
		t.Fatalf("aliases: idle=%d udp=%d mode=%s up=%d", c.ConnIdleSec, c.UDPIdleSec, c.VMessAuthMode, c.Hy2UpMbps)
	}

	c = Default()
	c.ApplyKV("trojan_remote_addr", "127.0.0.1")
	c.ApplyKV("trojan_remote_port", "8080")
	if c.FallbackAddr != "127.0.0.1:8080" {
		t.Fatalf("fallback pair: %q", c.FallbackAddr)
	}
	c = Default()
	c.ApplyKV("v2ray_fallback_port", "80")
	c.ApplyKV("v2ray_fallback_addr", "10.0.0.2")
	if c.FallbackAddr != "10.0.0.2:80" {
		t.Fatalf("fallback pair (port first): %q", c.FallbackAddr)
	}
}
