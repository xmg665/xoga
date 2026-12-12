package acl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseWireGuardOutboundForms(t *testing.T) {
	heki := `{"tag":"wg-us","type":"wireguard","server":"wg-us.example.com","server_port":51820,"private_key":"cHJpdg==","public_key":"cHVi","address":["10.66.0.2/32"],"mtu":1380,"reserved":[1,2,3]}`
	o, ok := ParseOutboundJSON([]byte(heki))
	if !ok || o.Type != "wireguard" || o.Server != "wg-us.example.com" || o.Port != 51820 || o.WGAddress != "10.66.0.2/32" || o.WGMTU != 1380 || o.WGReserved != "1,2,3" || o.WGPublicKey != "cHVi" {
		t.Fatalf("heki/panel form: %+v", o)
	}
	sb := `{"type":"wireguard","server":"1.2.3.4","server_port":2408,"local_address":["172.16.0.2/32","fd01::2/128"],"private_key":"a","peer_public_key":"b"}`
	o, ok = ParseOutboundJSON([]byte(sb))
	if !ok || o.WGAddress != "172.16.0.2/32,fd01::2/128" || o.WGPublicKey != "b" || o.Port != 2408 {
		t.Fatalf("sing-box form: %+v", o)
	}
	xr := `{"protocol":"wireguard","tag":"warp","settings":{"secretKey":"s","address":["172.16.0.2/32"],"peers":[{"publicKey":"p","endpoint":"engage.cloudflareclient.com:2408"}],"reserved":[9,8,7]}}`
	o, ok = ParseOutboundJSON([]byte(xr))
	if !ok || o.Type != "wireguard" || o.Server != "engage.cloudflareclient.com" || o.Port != 2408 || o.WGPrivateKey != "s" || o.WGPublicKey != "p" || o.WGReserved != "9,8,7" {
		t.Fatalf("xray form: %+v", o)
	}
	// action_value can be the JSON object itself.
	if o, ok := ParseOutboundURL(sb); !ok || o.Type != "wireguard" {
		t.Fatal("ParseOutboundURL must accept JSON objects")
	}
}

func TestRoutesTOMLWireGuardOut(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "routes.toml")
	toml := `
[[routes]]
rules=["domain:openai.com"]

[[routes.Outs]]
type="wireguard"
server="wg.example.com"
port=51820
private_key="cHJpdg=="
public_key="cHVi"
address="10.66.0.2/32,fd00::2/128"
mtu=1420
keepalive=25
reserved="1,2,3"
`
	if err := os.WriteFile(p, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(false, "", "", p, nil)
	r := e.DecideForNode(1, "openai.com", 443, "", "")
	if r.Action != ActionProxy || len(r.Outbounds) != 1 {
		t.Fatalf("route: %+v", r)
	}
	o := r.Outbounds[0]
	if o.Type != "wireguard" || o.Server != "wg.example.com" || o.Port != 51820 || o.WGAddress != "10.66.0.2/32,fd00::2/128" || o.WGKeepalive != 25 || o.WGReserved != "1,2,3" {
		t.Fatalf("out: %+v", o)
	}
}
