package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

// validated answers with an A record of the given TTL and verdict.
func validated(ttl uint32, v model.Validation) Resolver {
	return func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		m := new(dns.Msg).SetReply(q)
		m.AuthenticatedData = true
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4(192, 0, 2, 10),
		}}
		SetValidation(ctx, v)
		return m, model.RouteInfo{}, nil
	}
}

func TestMinTTLDoesNotRaiseSecureRecords(t *testing.T) {
	c := New(model.CacheConfig{MinTTL: 300, MaxTTL: 3600}, nil)
	defer c.Close()
	for verdict, want := range map[string]uint32{model.VerdictSecure: 30, model.VerdictInsecure: 300, "": 300} {
		q := new(dns.Msg).SetQuestion(dns.Fqdn("a"+verdict+".signed"), dns.TypeA)
		out, _, _, _, err := c.ResolveValidated(t.Context(), "lan", q,
			validated(30, model.Validation{Verdict: verdict, Expires: time.Now().Add(time.Hour)}))
		if err != nil || out.Answer[0].Header().Ttl != want {
			t.Errorf("%q: %v %v, want TTL %d", verdict, out, err, want)
		}
	}
}

func TestStaleOnDeadlineKeepsItsVerdict(t *testing.T) {
	c := New(model.CacheConfig{DisableOptimistic: true}, nil)
	defer c.Close()
	q := new(dns.Msg).SetQuestion("www.signed.", dns.TypeA)
	stored := model.Validation{Verdict: model.VerdictSecure, Expires: time.Now().Add(time.Hour)}
	if _, _, _, _, err := c.ResolveValidated(t.Context(), "lan", q, validated(1, stored)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	slow := func(ctx context.Context, _ *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		<-ctx.Done()
		return nil, model.RouteInfo{}, ctx.Err()
	}
	out, _, got, state, err := c.ResolveValidated(ctx, "lan", q, slow)
	if err != nil || state != Stale || out.AuthenticatedData || got != stored {
		t.Fatalf("%v %v state %v verdict %+v", out, err, state, got)
	}
}
