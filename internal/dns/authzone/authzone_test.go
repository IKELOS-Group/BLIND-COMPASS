package authzone

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func fixture(t testing.TB) *Engine {
	t.Helper()
	zones := []model.ZoneConfig{
		{Name: "int.example.test", File: "db.int.example.test", AutoPTR: true,
			Raw: "id IN A 192.0.2.80\nraw IN TXT \"from raw\"\n", Records: []model.RecordConfig{
				{Name: "id", Type: "A", Value: "10.110.20.20"},
				{Name: "id", Type: "A", Value: "100.118.66.14", Views: []string{"tailnet"}},
				{Name: "id", Type: "AAAA", Value: "2001:db8::20"},
				{Name: "binding", Type: "SVCB", Value: `1 id alpn="h2" ipv4hint=192.0.2.30`},
				{Name: "remote", Type: "CNAME", Value: "missing.forward.example."},
				{Name: "external", Type: "CNAME", Value: "WWW.example.net."},
				{Name: "private", Type: "CNAME", Value: "dns01.lan.example.test."},
				{Name: "loop", Type: "CNAME", Value: "loop"},
			}},
		{Name: "lan.example.test", Views: []string{"lan"}, File: "db.lan.example.test", AutoPTR: true},
		{Name: "lan.example.test", Views: []string{"tailnet"}, Policy: model.ZoneNXDomain},
		{Name: "home.sample.test", Views: []string{"tailnet"}, Policy: model.ZoneNXDomain},
		{Name: "apps.example.test", File: "db.apps.example.test", AutoPTR: true,
			Raw: "leaf.*.blank IN TXT \"empty wildcard ancestor\"\n*.loop IN A 192.0.2.11\n",
			Records: []model.RecordConfig{
				{Name: "gateway", Type: "A", Value: "192.0.2.10"},
				{Name: "gateway", Type: "AAAA", Value: "2001:db8::10"},
				{Name: "fixed.branch", Type: "A", Value: "192.0.2.12"},
				{Name: "nested", Type: "A", Value: "192.0.2.13"},
			}},
		{Name: "nested.apps.example.test", Views: []string{"tailnet"}, Policy: model.ZoneFallthrough},
		{Name: "20.110.10.in-addr.arpa", Views: []string{"lan"}, File: "db.20.110.10.in-addr.arpa"},
		{Name: "forward.example", Policy: model.ZoneFallthrough, Raw: `_tcp.example-leaf IN TXT "forward"`},
		{Name: "example", Raw: `
@ 90 IN SOA ns hostmaster 10 3600 900 1209600 120
@ IN NS ns
ns IN A 192.0.2.1
child IN NS ns.child
child IN NS ns.outside.example.net.
child IN DS 1234 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ns.child IN A 192.0.2.2
ns.child IN AAAA 2001:db8::2
empty IN NS ns.empty
ns.empty IN A 192.0.2.3
inner.child IN NS ns.inner.child
ns.inner.child IN A 192.0.2.4
alias IN CNAME ns.child
`},
		{Name: "child.example", Views: []string{"lan"}, Raw: "ns IN A 192.0.2.5"},
	}
	e, err := Build(zones, Options{BaseDir: filepath.Join("..", "..", "..", "testdata", "zones")})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func question(name string, typ uint16) dns.Question {
	return dns.Question{Name: name, Qtype: typ, Qclass: dns.ClassINET}
}

func types(rrs []dns.RR) []uint16 {
	var out []uint16
	for _, rr := range rrs {
		out = append(out, rr.Header().Rrtype)
	}
	return out
}

func TestLookup(t *testing.T) {
	e := fixture(t)
	const (
		in    = ".int.example.test."
		lan   = ".lan.example.test."
		apps = ".apps.example.test."
		nx    = dns.RcodeNameError
	)
	for _, tt := range []struct {
		label, view, name string
		typ               uint16
		zone              string
		rcode             int
		answer, ns, extra []uint16
		data, chase       string
		negativeTTL       uint32
	}{
		{label: "LAN override", view: "lan", name: "ID.INT.EXAMPLE.TEST", typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeA}, data: "10.110.20.20"},
		{label: "tailnet override", view: "tailnet", name: "id" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeA}, data: "100.118.66.14"},
		{label: "AAAA", view: "tailnet", name: "id" + in, typ: dns.TypeAAAA, zone: in[1:], answer: []uint16{dns.TypeAAAA}, data: "2001:db8::20"},
		{label: "tailnet LAN isolation", view: "tailnet", name: "dns01" + lan, typ: dns.TypeA, zone: lan[1:], rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "tailnet LAN isolation apex", view: "tailnet", name: lan[1:], typ: dns.TypeSOA, zone: lan[1:], rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "tailnet home isolation", view: "tailnet", name: "home.sample.test.", typ: dns.TypeA, zone: "home.sample.test.", rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "LAN home falls through", view: "lan", name: "home.sample.test.", typ: dns.TypeA},
		{label: "LAN address", view: "lan", name: "dns01" + lan, typ: dns.TypeA, zone: lan[1:], answer: []uint16{dns.TypeA}, data: "10.110.20.10"},
		{label: "multi-label wildcard", view: "lan", name: "v1.Foo" + apps, typ: dns.TypeA, zone: apps[1:], answer: []uint16{dns.TypeA}, data: "10.110.20.30"},
		{label: "closer wildcard", view: "lan", name: "foo.loop" + apps, typ: dns.TypeA, zone: apps[1:], answer: []uint16{dns.TypeA}, data: "192.0.2.11"},
		{label: "closest encloser blocks fallback wildcard", view: "lan", name: "foo.branch" + apps, typ: dns.TypeA, zone: apps[1:], rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "empty non-terminal", view: "lan", name: "branch" + apps, typ: dns.TypeA, zone: apps[1:], ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "empty non-terminal wildcard", view: "lan", name: "foo.blank" + apps, typ: dns.TypeA, zone: apps[1:], ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "wildcard NODATA", view: "lan", name: "foo" + apps, typ: dns.TypeAAAA, zone: apps[1:], ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "longest visible suffix", view: "tailnet", name: "absent.nested" + apps, typ: dns.TypeA},
		{label: "invisible suffix", view: "lan", name: "absent.nested" + apps, typ: dns.TypeA, zone: apps[1:], rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "fallthrough existing name", name: "example-leaf.forward.example.", typ: dns.TypeA, zone: "forward.example.", ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "raw TXT", name: "raw" + in, typ: dns.TypeTXT, zone: in[1:], answer: []uint16{dns.TypeTXT}},
		{label: "CNAME query", view: "tailnet", name: "portal" + in, typ: dns.TypeCNAME, zone: in[1:], answer: []uint16{dns.TypeCNAME}},
		{label: "local chase", view: "tailnet", name: "portal" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeCNAME, dns.TypeA}, data: "100.118.66.14"},
		{label: "cross-zone chase", view: "lan", name: "private" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeCNAME, dns.TypeA}, data: "10.110.20.10"},
		{label: "chase isolation", view: "tailnet", name: "private" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeCNAME}, rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "chase fallthrough", name: "remote" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeCNAME}, chase: "missing.forward.example."},
		{label: "chase external", name: "external" + in, typ: dns.TypeA, zone: in[1:], answer: []uint16{dns.TypeCNAME}, chase: "www.example.net."},
		{label: "chase loop", name: "loop" + in, typ: dns.TypeA, zone: in[1:], rcode: dns.RcodeServerFailure},
		{label: "SRV additional", view: "lan", name: "_console._https" + apps, typ: dns.TypeSRV, zone: apps[1:], answer: []uint16{dns.TypeSRV}, extra: []uint16{dns.TypeA, dns.TypeAAAA}},
		{label: "MX additional", view: "lan", name: in[1:], typ: dns.TypeMX, zone: in[1:], answer: []uint16{dns.TypeMX}, extra: []uint16{dns.TypeA}},
		{label: "MX additional hidden", view: "tailnet", name: in[1:], typ: dns.TypeMX, zone: in[1:], answer: []uint16{dns.TypeMX}},
		{label: "NS additional", view: "lan", name: in[1:], typ: dns.TypeNS, zone: in[1:], answer: []uint16{dns.TypeNS}, extra: []uint16{dns.TypeA, dns.TypeAAAA}},
		{label: "SOA", view: "lan", name: in[1:], typ: dns.TypeSOA, zone: in[1:], answer: []uint16{dns.TypeSOA}},
		{label: "HTTPS", name: "portal" + apps, typ: dns.TypeHTTPS, zone: apps[1:], answer: []uint16{dns.TypeHTTPS}},
		{label: "SVCB", name: "binding" + in, typ: dns.TypeSVCB, zone: in[1:], answer: []uint16{dns.TypeSVCB}},
		{label: "minimal ANY", name: "id" + in, typ: dns.TypeANY, zone: in[1:], answer: []uint16{dns.TypeHINFO}},
		{label: "minimal ANY at alias", name: "portal" + in, typ: dns.TypeANY, zone: in[1:], answer: []uint16{dns.TypeCNAME}},
		{label: "delegation at cut", name: "child.example.", typ: dns.TypeNS, zone: "example.", ns: []uint16{dns.TypeNS, dns.TypeNS}, extra: []uint16{dns.TypeA, dns.TypeAAAA}},
		{label: "outermost delegation with glue", name: "ns.inner.child.example.", typ: dns.TypeA, zone: "example.", ns: []uint16{dns.TypeNS, dns.TypeNS}, extra: []uint16{dns.TypeA, dns.TypeAAAA}},
		{label: "DS at cut with visible child", view: "lan", name: "child.example.", typ: dns.TypeDS, zone: "example.", answer: []uint16{dns.TypeDS}},
		{label: "missing DS at cut", name: "empty.example.", typ: dns.TypeDS, zone: "example.", ns: []uint16{dns.TypeSOA}, negativeTTL: 90},
		{label: "child visible", view: "lan", name: "ns.child.example.", typ: dns.TypeA, zone: "child.example.", answer: []uint16{dns.TypeA}, data: "192.0.2.5"},
		{label: "chase crosses delegation", name: "alias.example.", typ: dns.TypeA, zone: "example.", answer: []uint16{dns.TypeCNAME}, chase: "ns.child.example."},
		{label: "explicit PTR wins", view: "lan", name: "20.20.110.10.in-addr.arpa.", typ: dns.TypePTR, zone: "20.110.10.in-addr.arpa.", answer: []uint16{dns.TypePTR}, data: "id.int.example.test."},
		{label: "explicit PTR missing", view: "lan", name: "99.20.110.10.in-addr.arpa.", typ: dns.TypePTR, zone: "20.110.10.in-addr.arpa.", rcode: nx, ns: []uint16{dns.TypeSOA}, negativeTTL: 300},
		{label: "AutoPTR tailnet", view: "tailnet", name: "14.66.118.100.in-addr.arpa.", typ: dns.TypePTR, zone: "14.66.118.100.in-addr.arpa.", answer: []uint16{dns.TypePTR}, data: "id.int.example.test."},
		{label: "AutoPTR no stale override", view: "tailnet", name: "20.20.110.10.in-addr.arpa.", typ: dns.TypePTR},
		{label: "AutoPTR no wildcard", view: "tailnet", name: "30.20.110.10.in-addr.arpa.", typ: dns.TypePTR},
		{label: "AutoPTR missing", view: "tailnet", name: "99.66.118.100.in-addr.arpa.", typ: dns.TypePTR},
		{label: "AutoPTR hidden by longer zone", view: "tailnet", name: "13.2.0.192.in-addr.arpa.", typ: dns.TypePTR},
	} {
		t.Run(tt.label, func(t *testing.T) {
			got := e.Lookup(tt.view, question(tt.name, tt.typ))
			if got.Handled != (tt.zone != "") || got.Zone != tt.zone || got.Rcode != tt.rcode ||
				got.Chase != tt.chase || !reflect.DeepEqual(types(got.Answer), tt.answer) ||
				!reflect.DeepEqual(types(got.Ns), tt.ns) || !reflect.DeepEqual(types(got.Extra), tt.extra) {
				t.Fatalf("Lookup = %+v", got)
			}
			if len(got.Answer) != 0 && got.Answer[0].Header().Name != dns.Fqdn(tt.name) {
				t.Fatalf("answer owner is %q", got.Answer[0].Header().Name)
			}
			if tt.negativeTTL != 0 && got.Ns[0].Header().Ttl != tt.negativeTTL {
				t.Fatalf("negative TTL = %d, want %d", got.Ns[0].Header().Ttl, tt.negativeTTL)
			}
			if tt.data != "" {
				var data string
				switch rr := got.Answer[len(got.Answer)-1].(type) {
				case *dns.A:
					data = rr.A.String()
				case *dns.AAAA:
					data = rr.AAAA.String()
				case *dns.PTR:
					data = rr.Ptr
				}
				if data != tt.data {
					t.Fatalf("RDATA = %q, want %q", data, tt.data)
				}
			}
		})
	}
}

func TestBuildValidation(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "zones")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	zone := filepath.Join(dir, "outside")
	if err := os.WriteFile(zone, []byte("a IN A 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(zone, filepath.Join(base, "escape")); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(base, "large")
	if err := os.WriteFile(large, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, maxFileSize+1); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		label string
		zones []model.ZoneConfig
	}{
		{"include in raw", []model.ZoneConfig{{Name: "test", Raw: "$INCLUDE " + zone}}},
		{"include in structured", []model.ZoneConfig{{Name: "test", Records: []model.RecordConfig{{Name: "owner", Type: "A", Value: "192.0.2.1\n$INCLUDE " + zone}}}}},
		{"escaping relative path", []model.ZoneConfig{{Name: "test", File: "../outside"}}},
		{"escaping absolute path", []model.ZoneConfig{{Name: "test", File: zone}}},
		{"escaping symlink", []model.ZoneConfig{{Name: "test", File: "escape"}}},
		{"oversized file", []model.ZoneConfig{{Name: "test", File: "large"}}},
		{"out of zone", []model.ZoneConfig{{Name: "test", Raw: "owner.other. IN A 192.0.2.1"}}},
		{"wrong class", []model.ZoneConfig{{Name: "test", Raw: "owner CH TXT \"chaos\""}}},
		{"empty target", []model.ZoneConfig{{Name: "test", Raw: "owner IN CNAME"}}},
		{"multiple structured RRs", []model.ZoneConfig{{Name: "test", Records: []model.RecordConfig{{Name: "owner", Type: "A", Value: "192.0.2.1\nother IN A 192.0.2.2"}}}}},
		{"overlap all and specific", []model.ZoneConfig{{Name: "test", Views: []string{"lan"}}, {Name: "TEST."}}},
		{"overlap specific view", []model.ZoneConfig{{Name: "test", Views: []string{"lan"}}, {Name: "TEST.", Views: []string{"lan"}}}},
		{"CNAME mixed with text A", []model.ZoneConfig{{Name: "test", Raw: "owner IN A 192.0.2.1",
			Records: []model.RecordConfig{{Name: "owner", Type: "CNAME", Value: "target", Views: []string{"lan"}}}}}},
		{"multiple CNAME targets", []model.ZoneConfig{{Name: "test", Raw: "owner IN CNAME a\nowner IN CNAME b"}}},
		{"apex CNAME", []model.ZoneConfig{{Name: "test", Raw: "@ IN CNAME target"}}},
	} {
		t.Run(tt.label, func(t *testing.T) {
			if _, err := Build(tt.zones, Options{BaseDir: base}); err == nil {
				t.Fatal("Build succeeded")
			}
		})
	}

	e, err := Build([]model.ZoneConfig{{Name: "test", File: zone}}, Options{BaseDir: filepath.Dir(zone)})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Lookup("", question("a.test.", dns.TypeA)); len(got.Answer) != 1 {
		t.Fatalf("record from absolute file = %+v", got)
	}
}

func TestSynthesizedAuthorityAndIPv6Reverse(t *testing.T) {
	rs := []model.RecordConfig{
		{Name: "a", Type: "AAAA", Value: "2001:db8::1"},
		{Name: "b", Type: "AAAA", Value: "2001:db8::1", TTL: 60},
	}
	build := func() *Engine {
		e, err := Build([]model.ZoneConfig{{Name: "example", Records: rs, AutoPTR: true}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	q := question("example.", dns.TypeSOA)
	e := build()
	soa := e.Lookup("", q).Answer[0].(*dns.SOA)
	if soa.Ns != "ns.example." || soa.Hdr.Ttl != defaultTTL {
		t.Fatalf("synthesized SOA = %v", soa)
	}
	if ns := e.Lookup("", question("example.", dns.TypeNS)).Answer[0].(*dns.NS); ns.Ns != soa.Ns {
		t.Fatalf("synthesized NS = %v", ns)
	}
	rs[0], rs[1] = rs[1], rs[0]
	if got := build().Lookup("", q).Answer[0].(*dns.SOA).Serial; got != soa.Serial {
		t.Fatalf("reordered records changed serial from %d to %d", soa.Serial, got)
	}
	reverse, err := dns.ReverseAddr("2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	ptrs := e.Lookup("", question(reverse, dns.TypePTR)).Answer
	if len(ptrs) != 2 || ptrs[0].(*dns.PTR).Ptr != "a.example." || ptrs[1].(*dns.PTR).Ptr != "b.example." ||
		ptrs[0].Header().Ttl != 60 || ptrs[1].Header().Ttl != 60 {
		t.Fatalf("generated PTRs = %v", ptrs)
	}
	if got := e.Lookup("", question(reverse, dns.TypeTXT)); !got.Handled || got.Rcode != dns.RcodeSuccess ||
		len(got.Answer) != 0 || len(got.Ns) != 1 {
		t.Fatalf("generated PTR NODATA = %+v", got)
	}
}

func TestConcurrentLookupCopies(t *testing.T) {
	e := fixture(t)
	for _, q := range []dns.Question{
		question("id.int.example.test.", dns.TypeA),
		question("binding.int.example.test.", dns.TypeSVCB),
		question("int.example.test.", dns.TypeMX),
		question("missing.int.example.test.", dns.TypeA),
		question("child.example.", dns.TypeA),
	} {
		t.Run(q.Name, func(t *testing.T) {
			view := "guest"
			if q.Qtype == dns.TypeMX {
				view = "lan"
			}
			original := e.Lookup(view, q)
			want := fmt.Sprint(original)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for range 100 {
						got := e.Lookup(view, q)
						if fmt.Sprint(got) != want {
							t.Errorf("Lookup = %+v, want %s", got, want)
							return
						}
						for _, section := range [][]dns.RR{got.Answer, got.Ns, got.Extra} {
							for _, rr := range section {
								rr.Header().Name = "altered.example."
								switch rr := rr.(type) {
								case *dns.A:
									rr.A[0] ^= 255
								case *dns.AAAA:
									rr.AAAA[0] ^= 255
								case *dns.SVCB:
									for _, value := range rr.Value {
										if hints, ok := value.(*dns.SVCBIPv4Hint); ok {
											hints.Hint[0][0] ^= 255
										}
									}
								}
							}
						}
					}
				})
			}
			wg.Wait()
		})
	}
}

func BenchmarkLookup(b *testing.B) {
	e := fixture(b)
	q := question("portal.int.example.test.", dns.TypeA)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		e.Lookup("tailnet", q)
	}
}
