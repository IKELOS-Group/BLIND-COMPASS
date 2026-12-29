package telemetry

import (
	"net/http"
	"strconv"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Providers supply configuration and status labels, never per-client data.
type Providers struct {
	Cache    func() cache.Stats
	Egress   func() model.EgressStatus
	Upstream func() model.UpstreamStatus
	Filter   func() []model.ListStatus

	Protections func() model.ProtectionsStatus
}

type Metrics struct {
	handler http.Handler
	queries *prometheus.CounterVec
	latency prometheus.Histogram
	blocked prometheus.Counter

	verdicts                                      *prometheus.CounterVec
	validationFetches, disjointRetries, badRoutes prometheus.Counter
	backupAnswers                                 *prometheus.CounterVec
}

func NewMetrics(providers Providers) *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		handler: promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
		queries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "blind_compass_queries_total", Help: "DNS queries handled.",
		}, []string{"view", "source", "rcode", "transport"}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "blind_compass_query_latency_seconds", Help: "Time spent handling a DNS query.",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5},
		}),
		blocked: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "blind_compass_blocked_total", Help: "DNS queries blocked by policy.",
		}),
		verdicts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "blind_compass_dnssec_verdicts_total", Help: "Upstream answers validated, by verdict.",
		}, []string{"status"}),
		validationFetches: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "blind_compass_dnssec_fetches_total", Help: "DS and DNSKEY lookups made to validate answers.",
		}),
		disjointRetries: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "blind_compass_dnssec_disjoint_retries_total", Help: "Bogus answers retried on an operator-disjoint route.",
		}),
		badRoutes: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "blind_compass_dnssec_routes_reported_total", Help: "Routes reported for data that failed validation.",
		}),
		backupAnswers: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "blind_compass_backup_route_answers_total", Help: "Lookups answered by a backup route, by reason.",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.queries, m.latency, m.blocked, m.verdicts, m.validationFetches,
		m.disjointRetries, m.badRoutes, m.backupAnswers, newStatusCollector(providers))
	return m
}

func (m *Metrics) Handler() http.Handler { return m.handler }

func (m *Metrics) ObserveQuery(view, source string, rcode int, transport string, elapsed time.Duration) {
	switch source {
	case model.SourceAuth, model.SourceBlocked, model.SourceRewrite, model.SourceCache,
		model.SourceStale, model.SourceUpstream, model.SourceRefused, model.SourceFailed:
	default:
		source = "unknown"
	}
	switch transport {
	case "udp", "tcp", "dot", "doh", "simulate":
	default:
		transport = "unknown"
	}
	code := dns.RcodeToString[rcode]
	if rcode == -1 {
		code = "DROP"
	} else if rcode == dns.RcodeBadVers {
		code = "BADVERS"
	} else if code == "" {
		code = strconv.Itoa(rcode)
	}
	m.queries.WithLabelValues(view, source, code, transport).Inc()
	m.latency.Observe(elapsed.Seconds())
	if source == model.SourceBlocked {
		m.blocked.Inc()
	}
}

// The DNSSEC counters are no-ops on a nil Metrics.

func (m *Metrics) ObserveVerdict(status string) {
	if m != nil {
		m.verdicts.WithLabelValues(status).Inc()
	}
}

func (m *Metrics) ObserveValidationFetch() {
	if m != nil {
		m.validationFetches.Inc()
	}
}

func (m *Metrics) ObserveDisjointRetry() {
	if m != nil {
		m.disjointRetries.Inc()
	}
}

func (m *Metrics) ObserveBackupAnswer(reason string) {
	if m != nil {
		m.backupAnswers.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) ObserveReportedRoute() {
	if m != nil {
		m.badRoutes.Inc()
	}
}

type statusCollector struct {
	providers                                        Providers
	cacheHits, cacheStale, cacheMisses, cacheEntries *prometheus.Desc
	tunnelState, tunnelRTT, rotations, healthy       *prometheus.Desc
	routeEWMA, routeLoss, rules, directAllowed       *prometheus.Desc
	protectionRules                                  *prometheus.Desc
}

func newStatusCollector(p Providers) *statusCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("blind_compass_"+name, help, labels, nil)
	}
	routeLabels := []string{"tunnel", "relay", "resolver", "protocol"}
	return &statusCollector{
		providers:     p,
		cacheHits:     desc("cache_hits_total", "Fresh DNS cache hits."),
		cacheStale:    desc("cache_stale_total", "Stale DNS cache hits."),
		cacheMisses:   desc("cache_misses_total", "DNS cache misses."),
		cacheEntries:  desc("cache_entries", "DNS responses stored in the cache."),
		tunnelState:   desc("tunnel_state", "Current state of a tunnel.", "tunnel", "state"),
		tunnelRTT:     desc("tunnel_rtt_seconds", "Tunnel round-trip time.", "tunnel"),
		rotations:     desc("tunnel_rotations_total", "Completed tunnel rotations."),
		healthy:       desc("tunnels_healthy", "Whether verified egress is available."),
		routeEWMA:     desc("route_ewma_seconds", "Route round-trip time EWMA.", routeLabels...),
		routeLoss:     desc("route_loss_ratio", "Fraction of DNS queries lost on a route.", routeLabels...),
		rules:         desc("filter_rules", "Compiled rules per filter list.", "list"),
		directAllowed: desc("direct_egress_allowed", "Whether direct egress was enabled at startup."),

		protectionRules: desc("protection_rules", "Compiled rules per enabled Protection.", "protection"),
	}
}

func (c *statusCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		c.cacheHits, c.cacheStale, c.cacheMisses, c.cacheEntries,
		c.tunnelState, c.tunnelRTT, c.rotations, c.healthy,
		c.routeEWMA, c.routeLoss, c.rules, c.directAllowed, c.protectionRules,
	} {
		ch <- d
	}
}

func (c *statusCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, value, labels...)
	}
	counter := func(d *prometheus.Desc, value uint64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(value))
	}
	if get := c.providers.Cache; get != nil {
		s := get()
		counter(c.cacheHits, s.Hits)
		counter(c.cacheStale, s.Stale)
		counter(c.cacheMisses, s.Misses)
		gauge(c.cacheEntries, float64(s.Entries))
	}
	if get := c.providers.Egress; get != nil {
		s := get()
		counter(c.rotations, s.Rotations)
		gauge(c.healthy, boolValue(s.Healthy))
		gauge(c.directAllowed, boolValue(s.DirectEgressAllowed))
		for _, t := range s.Tunnels {
			gauge(c.tunnelState, 1, t.ID, string(t.State))
			gauge(c.tunnelRTT, t.RTTMillis/1000, t.ID)
		}
	}
	if get := c.providers.Upstream; get != nil {
		for _, r := range get().Routes {
			labels := []string{r.TunnelID, r.Relay, r.Resolver, r.Protocol}
			gauge(c.routeEWMA, r.EWMAMillis/1000, labels...)
			gauge(c.routeLoss, r.LossPercent/100, labels...)
		}
	}
	if get := c.providers.Filter; get != nil {
		for _, l := range get() {
			gauge(c.rules, float64(l.Rules), l.Name)
		}
	}
	if get := c.providers.Protections; get != nil {
		for _, p := range get().Protections {
			if p.Enabled {
				gauge(c.protectionRules, float64(p.Rules), p.ID)
			}
		}
	}
}

func boolValue(v bool) float64 {
	if v {
		return 1
	}
	return 0
}
