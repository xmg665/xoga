package panel

import "testing"

func TestApplySSPluginFromPanel(t *testing.T) {
	s := &NodeSpec{}
	applySSPlugin(s, "", nil, "shadow-tls", "host=www.microsoft.com:443;password=abc;version=3")
	if s.SSObfs != "shadow_tls" || s.SSShadowTLSPassword != "abc" || s.SSShadowTLSServer != "www.microsoft.com:443" || s.SSShadowTLSVersion != 3 {
		t.Fatalf("shadow-tls plugin: %+v", s)
	}
	s = &NodeSpec{}
	applySSPlugin(s, "", nil, "obfs-local", "obfs=tls;obfs-host=bing.com")
	if s.SSObfs != "tls" || s.SSObfsHost != "bing.com" {
		t.Fatalf("simple-obfs plugin: %+v", s)
	}
	s = &NodeSpec{}
	applySSPlugin(s, "http", []byte(`{"host":"a.com","path":"/"}`), "", "")
	if s.SSObfs != "http" || s.SSObfsHost != "a.com" {
		t.Fatalf("xboard obfs: %+v", s)
	}
}
