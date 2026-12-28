package views

import (
	"net/netip"
	"testing"

	"blind-compass/internal/model"
)

func TestClassify(t *testing.T) {
	configs := []model.ViewConfig{
		{Name: "lan", Listeners: []string{"dns"}, ClientCIDRs: []string{"10.110.20.0/24"}, NoUpstream: true},
		{Name: "tailnet", ClientCIDRs: []string{"::ffff:100.64.0.0/106", "fd7a:115c:a1e0::/48"}, NoBlocking: true},
		{Name: "drop", Listeners: []string{"dns"}, Action: model.ViewDrop},
		{Name: "refuse", Listeners: []string{"dot"}, Action: model.ViewRefuse},
	}
	c, err := New(configs)
	if err != nil {
		t.Fatal(err)
	}
	configs[0].Listeners[0] = "mutated"
	configs[0].ClientCIDRs[0] = "mutated"
	for _, tt := range []struct {
		listener, ip, name, action string
	}{
		{"dns", "10.110.20.20", "lan", model.ViewAllow},
		{"dns", "::ffff:10.110.20.20", "lan", model.ViewAllow},
		{"dot", "10.110.20.20", "refuse", model.ViewRefuse},
		{"dns", "100.118.66.14", "tailnet", model.ViewAllow},
		{"doh", "fd7a:115c:a1e0::1%tailscale0", "tailnet", model.ViewAllow},
		{"dns", "192.0.2.1", "drop", model.ViewDrop},
		{"doh", "192.0.2.1", "", ""},
	} {
		t.Run(tt.listener+"/"+tt.ip, func(t *testing.T) {
			v, ok := c.Classify(tt.listener, netip.MustParseAddr(tt.ip))
			if v.Name != tt.name || v.Action != tt.action || ok != (tt.name != "") ||
				v.NoUpstream != (tt.name == "lan") || v.NoBlocking != (tt.name == "tailnet") {
				t.Fatalf("Classify = %+v, %v", v, ok)
			}
			if v.Name == "lan" {
				v.Listeners[0] = "mutated result"
				v.ClientCIDRs[0] = "mutated result"
			}
		})
	}
	if v, ok := c.Classify("dns", netip.MustParseAddr("10.110.20.1")); !ok ||
		v.Listeners[0] != "dns" || v.ClientCIDRs[0] != "10.110.20.0/24" {
		t.Fatalf("Classify after mutation = %+v, %v", v, ok)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, config := range [][]model.ViewConfig{
		{{Name: "lan", ClientCIDRs: []string{"10.110.20.1"}}},
		{{Name: "lan", Action: "invalid"}},
		{{Name: "lan"}, {Name: "lan"}},
		{{}},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("New(%+v) succeeded", config)
		}
	}
}
