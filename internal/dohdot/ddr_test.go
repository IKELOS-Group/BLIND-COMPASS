package dohdot

import (
	"strings"
	"testing"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

func TestDDR(t *testing.T) {
	endpoints := []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:53"},
		{Name: "dot", Protocol: model.ProtoDoT, Address: "127.0.0.1:8853"},
		{Name: "doh", Protocol: model.ProtoDoH, Address: "[2001:db8::1]:443"},
		{Name: "unbound", Protocol: model.ProtoDoT, Address: "127.0.0.1:0"},
	}
	names := []string{"Resolve.Example.", "*.example", "127.0.0.1"}
	q := dns.Question{Name: "_DNS.RESOLVER.ARPA.", Qtype: dns.TypeSVCB, Qclass: dns.ClassINET}
	got := DDRLookup(q, endpoints, names)
	if !got.Handled || got.Rcode != dns.RcodeSuccess || len(got.Answer) != 2 || len(got.Extra) != 2 {
		t.Fatalf("unexpected DDR response: %+v", got)
	}
	for i, expected := range [][]string{
		{"resolve.example.", "alpn=\"dot\"", "port=\"8853\"", "ipv4hint=\"127.0.0.1\""},
		{"resolve.example.", "alpn=\"h2,http/1.1\"", "ipv6hint=\"2001:db8::1\"", "dohpath=\"/dns-query{?dns}\""},
	} {
		rr := got.Answer[i].String()
		for _, fragment := range expected {
			if !strings.Contains(rr, fragment) {
				t.Errorf("DDR RR %q is missing %q", rr, fragment)
			}
		}
	}
	msg := &dns.Msg{Answer: got.Answer, Extra: got.Extra}
	if wire, err := msg.Pack(); err != nil || new(dns.Msg).Unpack(wire) != nil {
		t.Fatalf("could not round trip DDR response: %v", err)
	}
	for _, q := range []dns.Question{
		{Name: q.Name, Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "other.resolver.arpa.", Qtype: dns.TypeSVCB, Qclass: dns.ClassINET},
		{Name: "resolver.arpa.", Qtype: dns.TypeSOA, Qclass: dns.ClassINET},
	} {
		result := DDRLookup(q, endpoints, names)
		if !result.Handled || len(result.Answer) != 0 || result.Rcode != dns.RcodeSuccess {
			t.Fatalf("expected DDR NODATA for %+v, got %+v", q, result)
		}
	}
	q.Name = "unrelated.example."
	if DDRLookup(q, endpoints, names).Handled {
		t.Fatal("DDR answered an unrelated query")
	}
}

func TestDoHNegativeTTL(t *testing.T) {
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}, Ns: []dns.RR{
		&dns.SOA{Hdr: dns.RR_Header{Ttl: 20}, Minttl: 60},
		&dns.SOA{Hdr: dns.RR_Header{Ttl: 30}, Minttl: 10},
	}}
	if got := cacheControl(m); got != "private, max-age=10" {
		t.Fatalf("negative cache control = %q", got)
	}
	m.Rcode = dns.RcodeServerFailure
	if got := cacheControl(m); got != "no-store" {
		t.Fatalf("SERVFAIL cache control = %q", got)
	}
}
