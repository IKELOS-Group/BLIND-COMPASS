package server_test

import (
	"strings"
	"testing"
)

func TestDNSSECConfigSection(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()
	r := e.want(200, e.do("GET", "/api/v1/config", nil))
	if !strings.Contains(r.body, `"dnssec":{"validate":true}`) ||
		!strings.Contains(r.body, `"dnssec_trust_anchors":[".\t0\tIN\tDS\t`) {
		t.Fatal("config response missing default DNSSEC settings or built-in trust anchors")
	}

	bad := e.want(422, e.do("PUT", "/api/v1/config/dnssec", `{"negative_trust_anchors":["bad name"]}`, "If-Match", e.revision()))
	if !strings.Contains(bad.body, `"dnssec.negative_trust_anchors[0]"`) {
		t.Fatal(bad.body)
	}
	e.want(200, e.do("PUT", "/api/v1/config/dnssec", `{"validate":false,"negative_trust_anchors":[" Corp.Example. "]}`, "If-Match", e.revision()))
	cfg := e.stored().DNSSEC
	if cfg.Enabled() || len(cfg.NegativeTrustAnchors) != 1 || cfg.NegativeTrustAnchors[0] != "corp.example." {
		t.Fatalf("unexpected stored settings: %+v", cfg)
	}
}
