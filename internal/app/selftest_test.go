package app

import (
	"net/netip"
	"testing"

	"blind-compass/internal/dns/views"
	"blind-compass/internal/model"
)

func TestSelfTestClient(t *testing.T) {
	listener := func(name, address string) model.ListenerConfig {
		return model.ListenerConfig{Name: name, Protocol: model.ProtoDNS, Address: address}
	}
	view := func(name string, listeners []string, cidrs ...string) model.ViewConfig {
		return model.ViewConfig{Name: name, Listeners: listeners, ClientCIDRs: cidrs, Action: model.ViewAllow}
	}
	two := []model.ListenerConfig{listener("lan", "192.168.1.2:53"), listener("tailnet", "[fd7a::2]:53")}
	lan := view("lan", []string{"lan"}, "192.168.1.0/24")
	tailnet := view("tailnet", []string{"tailnet"}, "100.64.0.0/10")
	localOnly, refuse := lan, lan
	localOnly.Name, localOnly.NoUpstream, refuse.Action = "private", true, model.ViewRefuse
	for _, tt := range []struct {
		name             string
		listeners        []model.ListenerConfig
		views            []model.ViewConfig
		listener, client string // empty when no View may go upstream
	}{
		{"loopback first", two, []model.ViewConfig{view("local", nil, "127.0.0.0/8", "192.168.1.0/24")}, "lan", "127.0.0.1"},
		{"IPv6 loopback", two, []model.ViewConfig{view("local", nil, "::1/128")}, "lan", "::1"},
		{"the listener's own address", two, []model.ViewConfig{lan, tailnet}, "lan", "192.168.1.2"},
		{"an address of the View", []model.ListenerConfig{listener("lan", "0.0.0.0:53"), listener("tailnet", ":53")},
			[]model.ViewConfig{lan, tailnet}, "lan", "192.168.1.1"},
		{"a View that keeps local", two, []model.ViewConfig{localOnly, tailnet}, "tailnet", "100.64.0.1"},
		{"a View that refuses", two, []model.ViewConfig{refuse, tailnet}, "tailnet", "100.64.0.1"},
		{"a single host", []model.ListenerConfig{listener("lan", ":53")}, []model.ViewConfig{view("one", nil, "10.0.0.7/32")}, "lan", "10.0.0.7"},
		{"none goes upstream", two, []model.ViewConfig{localOnly, refuse}, "", ""},
		{"no Views", two, nil, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			classifier, err := views.New(tt.views)
			if err != nil {
				t.Fatal(err)
			}
			got, client, ok := selfTestClient(classifier, tt.listeners, tt.views)
			if ok != (tt.client != "") || got != tt.listener || ok && client != netip.MustParseAddr(tt.client) {
				t.Fatalf("got %q %v %v", got, client, ok)
			}
		})
	}
}

// The self-test reaches the upstream on a Node whose Views shut out loopback,
// and leaves nothing that reads as a client's traffic.
func TestSelfTestRunsUnderTheNodesViews(t *testing.T) {
	twoViews := testConfig("127.0.0.1:0")
	twoViews.Listeners = []model.ListenerConfig{
		{Name: "lan", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
		{Name: "tailnet", Protocol: model.ProtoDNS, Address: "127.0.0.2:0"},
	}
	twoViews.Views = []model.ViewConfig{
		{Name: "lan", Listeners: []string{"lan"}, ClientCIDRs: []string{"192.168.1.0/24"}, Action: model.ViewAllow},
		{Name: "tailnet", Listeners: []string{"tailnet"}, ClientCIDRs: []string{"100.64.0.0/10"}, Action: model.ViewAllow},
	}
	localOnly := testConfig("127.0.0.1:0")
	localOnly.Views[0].NoUpstream = true
	defaults := testConfig("127.0.0.1:0")
	defaults.Listeners, defaults.Views = []model.ListenerConfig{{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"}}, nil

	for name, tt := range map[string]struct {
		config *model.Config
		runs   bool
	}{"two Views without loopback": {twoViews, true}, "local data only": {localOnly, false}, "default Views": {defaults, true}} {
		t.Run(name, func(t *testing.T) {
			a := startWith(t, tt.config)
			got, err := a.TestDNSSEC(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !tt.runs {
				if got.Status != "could_not_run" || got.Summary != "DNSSEC check could not run. No View allows upstream lookups." ||
					got.Attempts == nil || len(got.Attempts) != 0 {
					t.Fatalf("self-test = %+v", got)
				}
				return
			}
			// There is no tunnel here, so an admitted lookup fails upstream; a
			// client that no View admits is refused.
			if len(got.Attempts) == 0 {
				t.Fatalf("self-test = %+v", got)
			}
			for _, attempt := range got.Attempts {
				if attempt.Rcode != "SERVFAIL" {
					t.Fatalf("attempt = %+v", attempt)
				}
			}
			if logged := a.Queries().Recent(100); len(logged) != 0 {
				t.Fatalf("the self-test was logged: %+v", logged)
			}
		})
	}
}
