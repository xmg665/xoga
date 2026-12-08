package config

import "testing"

func TestParseFallbackRules(t *testing.T) {
	rs := ParseFallbackRules(" sni:Blog.Example.com,alpn:h2=127.0.0.1:81 ; path:/api=[::1]:82;bad;sni:x=noport;foo:bar=1.2.3.4:5;=1.1.1.1:1")
	if len(rs) != 2 {
		t.Fatalf("got %+v", rs)
	}
	if rs[0] != (FallbackRule{SNI: "blog.example.com", ALPN: "h2", Addr: "127.0.0.1:81"}) {
		t.Fatalf("rule0 %+v", rs[0])
	}
	if rs[1] != (FallbackRule{Path: "/api", Addr: "[::1]:82"}) {
		t.Fatalf("rule1 %+v", rs[1])
	}
	c := Default()
	c.ApplyKV("fallback_rules", "path:/x=127.0.0.1:9")
	if len(c.FallbackRules) != 1 {
		t.Fatal("ApplyKV did not set fallback_rules")
	}
}
