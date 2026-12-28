package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	dnsserver "blind-compass/internal/dns"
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
	q, err := diagnosticQuestion(name, r.Type)
	if err != nil {
		return model.TraceResult{}, err
	}
	a.stateMu.Lock()
	local := dnsserver.IsLocalName(q.Question[0].Name, a.applied.zones)
	a.stateMu.Unlock()
	if local {
		return model.TraceResult{}, model.ErrLocalName
	}
	if !a.tracing.CompareAndSwap(false, true) {
		return model.TraceResult{}, model.ErrBusy
	}
	defer a.tracing.Store(false)

	out, err := a.engine.Trace(ctx, q)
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

func diagnosticQuestion(name, typ string) (*dns.Msg, error) {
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
	q.SetEdns0(1232, false)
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
