package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/diagreport"
	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/views"
	"blind-compass/internal/model"
)

func (a *App) event(level model.EventLevel, kind, code, subject, message string) {
	a.events.Record(model.Event{Level: level, Kind: kind, Code: code, Subject: subject, Message: message})
}

func (a *App) Events(limit int) []model.Event { return a.events.Recent(limit) }
func (a *App) Servers() []model.ServerStatus  { return a.pool.Servers() }
func (a *App) PreviewServers(c model.VPNConfig) (model.ServerPreview, error) {
	return a.pool.PreviewServers(c)
}
func (a *App) TestServer(ctx context.Context, name string) (model.ServerTest, error) {
	return a.pool.TestServer(ctx, name)
}
func (a *App) Trace(ctx context.Context, r model.TraceRequest) (model.TraceResult, error) {
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = "example.com"
	}
	q, err := diagnosticQuestion(name, r.Type, r.DO, r.CD)
	if err != nil {
		return model.TraceResult{}, err
	}
	a.stateMu.Lock()
	local := dnsserver.IsLocalName(q.Question[0], r.DO, r.CD, a.applied.zones)
	a.stateMu.Unlock()
	if local {
		return model.TraceResult{}, model.ErrLocalName
	}
	if !a.tracing.CompareAndSwap(false, true) {
		return model.TraceResult{}, model.ErrBusy
	}
	defer a.tracing.Store(false)

	var observe []func(*model.TraceResult, *dns.Msg, model.RouteInfo)
	if v := a.validator(); v != nil && !r.CD {
		// Validation needs the signatures whatever the traced client asked.
		q.AuthenticatedData, q.CheckingDisabled = true, true
		q.SetEdns0(1232, true)
		q.Extra = q.Extra[len(q.Extra)-1:]
		observe = append(observe, a.validateTrace(ctx, v, q, r.DO))
	}
	out, err := a.engine.Trace(ctx, q, observe...)
	out.DO, out.CD = r.DO, r.CD
	if err != nil || len(out.Hops) == 0 {
		return out, err
	}
	for _, attempt := range out.Attempts {
		if !attempt.Won {
			continue
		}
		route := attempt.Route
		leg := &out.Hops[0]
		vpn := model.TraceHop{Kind: "vpn", Name: route.TunnelName, Operator: route.VPNOperator, Estimated: true}
		for _, t := range a.pool.Status().Tunnels {
			if t.ID == route.TunnelID {
				vpn.Millis = min(max(t.RTTMillis, 0), leg.Millis)
				break
			}
		}
		leg.Millis -= vpn.Millis
		out.Hops = append([]model.TraceHop{vpn}, out.Hops...)
		break
	}
	return out, nil
}

func (a *App) RouteHistory() []model.RouteHistory { return a.engine.RouteHistory() }

func (a *App) diagnosticListener(client netip.Addr) string {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	var listener string
	for i, l := range a.applied.allListen {
		if i == 0 {
			listener = l.Name
		}
		if a.curViews != nil {
			if _, admitted := a.curViews.Classify(l.Name, client); admitted {
				return l.Name
			}
		}
	}
	return listener
}

// selfTestClient picks a listener and a client address that some View admits and
// lets go upstream: loopback if it can be, else a listener's own address, else
// an address the View names. ok is false when there is none.
func selfTestClient(classifier *views.Classifier, listeners []model.ListenerConfig, configs []model.ViewConfig) (string, netip.Addr, bool) {
	var name string
	var client netip.Addr
	admitted := func(listener string, addr netip.Addr) bool {
		if classifier == nil || !addr.IsValid() || addr.IsUnspecified() {
			return false
		}
		view, ok := classifier.Classify(listener, addr)
		if !ok || view.NoUpstream || view.Action != "" && view.Action != model.ViewAllow {
			return false
		}
		name, client = listener, addr
		return true
	}
	for _, addr := range []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()} {
		for _, l := range listeners {
			if admitted(l.Name, addr) {
				return name, client, true
			}
		}
	}
	for _, l := range listeners {
		host, _, _ := net.SplitHostPort(l.Address)
		if addr, err := netip.ParseAddr(host); err == nil && admitted(l.Name, addr.WithZone("").Unmap()) {
			return name, client, true
		}
	}
	for _, v := range configs {
		for _, cidr := range v.ClientCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			// The first host address: a block's own address is not one,
			// unless the block is too small to have both.
			addr := p.Masked().Addr()
			if p.Bits() < addr.BitLen()-1 {
				addr = addr.Next()
			}
			for _, l := range listeners {
				if admitted(l.Name, addr.Unmap()) {
					return name, client, true
				}
			}
		}
	}
	return "", netip.Addr{}, false
}

func (a *App) TestDNSSEC(ctx context.Context) (model.DNSSECTestResult, error) {
	if !a.tracing.CompareAndSwap(false, true) {
		return model.DNSSECTestResult{}, model.ErrBusy
	}
	defer a.tracing.Store(false)

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	a.stateMu.Lock()
	listener, client, admitted := selfTestClient(a.curViews, a.applied.allListen, a.applied.views)
	a.stateMu.Unlock()
	res := model.DNSSECTestResult{
		Status: "could_not_run", Summary: "DNSSEC check could not run. No View allows upstream lookups.",
		Attempts: []model.DNSSECAttempt{},
	}
	// A "simulate" lookup is neither logged, archived nor counted, so the
	// borrowed client address never reads as that client's traffic.
	lookup := func(ctx context.Context, name string) model.QueryEvent {
		// Advertise EDNS to receive EDE, and AD to learn the verdict. Leave DO
		// and CD clear.
		q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA).SetEdns0(1232, false)
		q.AuthenticatedData = true
		_, event := a.pipeline.Handle(ctx, model.QueryRequest{
			Msg: q, Client: client, Listener: listener, Transport: "simulate", BypassCache: true,
		})
		return event
	}
	if admitted {
		res = diagreport.TestDNSSEC(ctx, lookup)
	}
	a.dnssecMu.Lock()
	a.dnssecLast, a.dnssecAt = &res, time.Now()
	a.dnssecMu.Unlock()
	return res, nil
}

// How long a self-test result feeds the diagnostics page before it is run
// again. A test that could not finish is retried sooner.
const (
	dnssecTestFresh = 15 * time.Minute
	dnssecTestRetry = time.Minute
)

// recentDNSSEC returns the last self-test result, running the test only when
// that result is missing or old. The diagnostics page polls, and each run
// costs upstream lookups and holds the trace lock, so it must not run per poll.
func (a *App) recentDNSSEC(ctx context.Context) *model.DNSSECTestResult {
	a.dnssecMu.Lock()
	last, at := a.dnssecLast, a.dnssecAt
	a.dnssecMu.Unlock()
	if last != nil {
		fresh := dnssecTestRetry
		if last.Status == "ok" || last.Status == "bad" {
			fresh = dnssecTestFresh
		}
		if time.Since(at) < fresh {
			return last
		}
	}
	if res, err := a.TestDNSSEC(ctx); err == nil {
		return &res
	}
	return last
}

func diagnosticQuestion(name, typ string, do, cd bool) (*dns.Msg, error) {
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid DNS name")
	}
	typeName := strings.ToUpper(strings.TrimSpace(typ))
	if typeName == "" {
		typeName = "A"
	}
	qtype, ok := dns.StringToType[typeName]
	if !ok {
		return nil, fmt.Errorf("unknown record type %q", typ)
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.SetEdns0(1232, do)
	q.CheckingDisabled = cd
	return q, nil
}

type lookupRate struct {
	mu      sync.Mutex
	buckets [60]struct {
		second int64
		count  int
	}
}

func (r *lookupRate) record(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	second := now.Unix()
	b := &r.buckets[second%int64(len(r.buckets))]
	if b.second != second {
		b.second, b.count = second, 0
	}
	b.count++
}

func (r *lookupRate) recent(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var total int
	for _, b := range r.buckets {
		if age := now.Unix() - b.second; age >= 0 && age < int64(len(r.buckets)) {
			total += b.count
		}
	}
	return total
}
