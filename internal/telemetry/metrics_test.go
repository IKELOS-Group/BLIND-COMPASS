package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func TestMetricsPrivateRegistryAndLiveProviders(t *testing.T) {
	healthy := true
	m := NewMetrics(Providers{
		Cache: func() cache.Stats { return cache.Stats{Hits: 4, Stale: 3, Misses: 2, Entries: 1} },
		Egress: func() model.EgressStatus {
			return model.EgressStatus{Healthy: healthy, DirectEgressAllowed: true, Rotations: 3,
				Tunnels: []model.TunnelStatus{{
					TunnelInfo: model.TunnelInfo{ID: "exit"}, State: model.TunnelActive,
					RTTMillis: 250, Endpoint: "192.0.2.42", LastError: "private.example.",
				}},
			}
		},
		Upstream: func() model.UpstreamStatus {
			return model.UpstreamStatus{Routes: []model.RouteStatus{{
				RouteInfo:  model.RouteInfo{TunnelID: "exit", Relay: "relay", Resolver: "resolver", Protocol: "odoh"},
				EWMAMillis: 125, LossPercent: 25, Reason: "private.example.",
			}}}
		},
		Filter: func() []model.ListStatus {
			return []model.ListStatus{{Name: "privacy", Rules: 10, URL: "https://private.example/"}}
		},
	})
	m.ObserveQuery("lan", model.SourceBlocked, dns.RcodeNameError, "udp", time.Millisecond)
	m.ObserveQuery("guest", model.SourceUpstream, dns.RcodeSuccess, "doh", 250*time.Millisecond)
	scrape := func(m *Metrics) string {
		t.Helper()
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("scrape HTTP %d: %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	out := scrape(m)
	for _, want := range []string{
		`blind_compass_queries_total{rcode="NXDOMAIN",source="blocked",transport="udp",view="lan"} 1`,
		`blind_compass_queries_total{rcode="NOERROR",source="upstream",transport="doh",view="guest"} 1`,
		"blind_compass_query_latency_seconds_count 2", "blind_compass_blocked_total 1",
		"blind_compass_cache_hits_total 4", "blind_compass_cache_stale_total 3",
		"blind_compass_cache_misses_total 2", "blind_compass_cache_entries 1",
		`blind_compass_tunnel_state{state="active",tunnel="exit"} 1`,
		`blind_compass_tunnel_rtt_seconds{tunnel="exit"} 0.25`,
		"blind_compass_tunnel_rotations_total 3", "blind_compass_tunnels_healthy 1",
		`blind_compass_route_ewma_seconds{protocol="odoh",relay="relay",resolver="resolver",tunnel="exit"} 0.125`,
		`blind_compass_route_loss_ratio{protocol="odoh",relay="relay",resolver="resolver",tunnel="exit"} 0.25`,
		`blind_compass_filter_rules{list="privacy"} 10`, "blind_compass_direct_egress_allowed 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("scrape missing %q", want)
		}
	}
	for _, forbidden := range []string{"192.0.2.42", "private.example", "go_goroutines"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("scrape exposed %q", forbidden)
		}
	}
	healthy = false
	if got := scrape(m); !strings.Contains(got, "blind_compass_tunnels_healthy 0") {
		t.Fatal("provider status was cached")
	}
	if out := scrape(NewMetrics(Providers{})); strings.Contains(out, `view="lan"`) {
		t.Fatal("metrics registry shared another instance's queries")
	}
}
