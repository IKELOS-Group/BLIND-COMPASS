package app

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

func startWith(t *testing.T, cfg *model.Config) *App {
	t.Helper()
	a, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: t.Output()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	apply(t, a, cfg)
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

func apply(t *testing.T, a *App, cfg *model.Config) {
	t.Helper()
	if _, err := a.store.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
}

// An operator pairs the secondary with the certificate from HAStatus; a zone
// edit on the primary is then served by the secondary within a second.
func TestApp_HAPairServesPrimaryZones(t *testing.T) {
	const token = "cluster-token-for-tests-0123456789"
	pc := testConfig("127.0.0.1:0")
	// The store refuses port 0 for HA, so borrow a free non-ephemeral port.
	free := listenNonEphemeral(t)
	free.Close()
	pc.HA = model.HAConfig{Mode: model.HAPrimary, ListenAddress: free.Addr().String(), Token: token}
	primary := startWith(t, pc)
	pem := primary.HAStatus().CAPEM
	if pem == "" {
		t.Fatalf("primary does not expose its certificate (config_error=%q)", primary.Status().ConfigError)
	}

	sc := testConfig("127.0.0.1:0")
	sc.Zones = nil
	sc.HA = model.HAConfig{Mode: model.HASecondary, PrimaryURL: "https://" + primary.HAAddr().String(), CAPEM: pem, Token: token}
	secondary := startWith(t, sc)
	addr := secondary.ListenerAddr("dns", "udp").String()
	waitFor(t, 5*time.Second, "initial sync", func() bool {
		r := queryUDP(t, addr, "app.int.example.test", dns.TypeA)
		return len(r.Answer) == 1
	})

	cfg, _, err := primary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Zones = append([]model.ZoneConfig{}, cfg.Zones...)
	next.Zones = append(next.Zones, model.ZoneConfig{Name: "new.example.test",
		Records: []model.RecordConfig{{Name: "@", Type: "A", Value: "10.10.0.9"}}})
	apply(t, primary, &next)
	waitFor(t, time.Second, "edit replicated", func() bool {
		return len(queryUDP(t, addr, "new.example.test", dns.TypeA).Answer) == 1
	})
}

func TestApp_SimulatePicksListenerAdmittingClient(t *testing.T) {
	cfg := store.DefaultConfig()
	cfg.Listeners = []model.ListenerConfig{
		{Name: "lan", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
		{Name: "tail", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
	}
	cfg.Views = []model.ViewConfig{
		{Name: "lan", Listeners: []string{"lan"}, ClientCIDRs: []string{"10.110.20.0/24"}},
		{Name: "tailnet", Listeners: []string{"tail"}, ClientCIDRs: []string{"100.64.0.0/10"}},
	}
	a := startWith(t, cfg)
	for client, want := range map[string][2]string{
		"10.110.20.55":  {"lan", "lan"},
		"100.91.218.31": {"tail", "tailnet"},
		"192.0.2.1":     {"lan", ""},
	} {
		res, err := a.Simulate(t.Context(), model.SimulateRequest{Name: "x.example", Client: client})
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]string{res.Event.Listener, res.Event.View}; got != want {
			t.Errorf("%s: listener and view %v, want %v", client, got, want)
		}
	}
}
