package dnssec

import (
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func clamped(t *testing.T, tr *testTree, o Options, m *dns.Msg, want Status) (*Validator, Result, *dns.Msg) {
	t.Helper()
	v := New(o)
	got := v.Validate(t.Context(), m.Question[0], m, tr.server().fetch)
	if got.Status != want {
		t.Fatal(got.Status, got.Reason)
	}
	before := m.String()
	out := v.Clamp(m, got)
	if m.String() != before {
		t.Fatal("response was modified")
	}
	return v, got, out
}

func ttls(rrs []dns.RR) (out []uint32) {
	for _, r := range rrs {
		out = append(out, r.Header().Ttl)
	}
	return out
}

func inflate(m *dns.Msg) {
	for _, r := range slices.Concat(m.Answer, m.Ns) {
		r.Header().Ttl = 1 << 30
	}
}

func TestClampTTL(t *testing.T) {
	tr := newTree(t, treeConfig{})
	m := tr.query("www.zone.test.", dns.TypeA)
	inflate(m)
	_, _, out := clamped(t, tr, tr.options(), m, Secure)
	if got := ttls(out.Answer); !slices.Equal(got, []uint32{300, 300}) {
		t.Errorf("original TTL: %v", got)
	}
	// A TTL already lower is left alone.
	m.Answer[0].Header().Ttl = 7
	_, _, out = clamped(t, tr, tr.options(), m, Secure)
	if got := ttls(out.Answer); !slices.Equal(got, []uint32{7, 300}) {
		t.Errorf("lower TTL: %v", got)
	}

	// Signatures close to expiry bound it further, as of the time of clamping.
	tr.zones["zone.test."].expiration = testNow.Add(100 * time.Second)
	m = tr.query("www.zone.test.", dns.TypeA)
	inflate(m)
	now := testNow
	o := tr.options()
	o.Now = func() time.Time { return now }
	v, result, out := clamped(t, tr, o, m, Secure)
	if got := ttls(out.Answer); !slices.Equal(got, []uint32{100, 100}) {
		t.Errorf("expiry: %v", got)
	}
	now = testNow.Add(40 * time.Second)
	if got := ttls(v.Clamp(m, result).Answer); !slices.Equal(got, []uint32{60, 60}) {
		t.Errorf("later: %v", got)
	}
	now = testNow.Add(time.Hour)
	if got := ttls(v.Clamp(m, result).Answer); !slices.Equal(got, []uint32{0, 0}) {
		t.Errorf("expired: %v", got)
	}
}

func TestClampStripsUncovered(t *testing.T) {
	tr := newTree(t, treeConfig{})
	m := tr.query("www.zone.test.", dns.TypeA)
	sig := m.Answer[1].(*dns.RRSIG)
	m.Answer = append(m.Answer, badSigs(sig, 1)...)
	m.Ns = []dns.RR{rr(t, "zone.test. 300 IN NS ns.invalid.")}
	m.Extra = []dns.RR{rr(t, "ns.invalid. 300 IN A 203.0.113.1")}
	m.SetEdns0(1232, true)
	opt := m.IsEdns0().String()
	_, result, out := clamped(t, tr, tr.options(), m, Secure)
	if len(out.Answer) != 2 || out.Answer[1].(*dns.RRSIG).Signature != sig.Signature {
		t.Errorf("answer: %v", out.Answer)
	}
	if len(out.Ns) != 0 || len(out.Extra) != 1 || out.IsEdns0() == nil || out.IsEdns0().String() != opt {
		t.Errorf("authority %v, additional %v", out.Ns, out.Extra)
	}
	if !out.AuthenticatedData {
		t.Error("AD not set")
	}
	// A record that was not validated does not survive, whatever its name.
	other := m.Copy()
	other.Answer[0].(*dns.A).A[3]++
	if got := New(tr.options()).Clamp(other, result).Answer; len(got) != 1 {
		t.Errorf("altered record kept: %v", got)
	}
}

func TestClampKeepsProofs(t *testing.T) {
	count := func(rrs []dns.RR, rtype uint16) int {
		return len(rrs) - len(drop(slices.Clone(rrs), isType(rtype)))
	}
	for _, nsec3 := range []*nsec3Config{nil, {}} {
		tr := newTree(t, treeConfig{zoneNSEC3: nsec3})
		denial := dns.TypeNSEC
		if nsec3 != nil {
			denial = dns.TypeNSEC3
		}
		for _, name := range []string{"nope.zone.test.", "x.wild.zone.test.", "cross.zone.test.", "host.dn.zone.test.", "dangling.zone.test."} {
			m := tr.query(name, dns.TypeA)
			inflate(m)
			want, proofs := len(m.Answer), count(m.Ns, denial)
			_, _, out := clamped(t, tr, tr.options(), m, Secure)
			if len(out.Answer) != want || count(out.Ns, denial) != proofs || count(out.Ns, dns.TypeSOA) != count(m.Ns, dns.TypeSOA) {
				t.Errorf("%s: kept answer %v authority %v of\n%s", name, out.Answer, out.Ns, m)
			}
			for _, r := range slices.Concat(out.Answer, out.Ns) {
				if r.Header().Ttl > 3600 {
					t.Errorf("%s: unclamped %v", name, r)
				}
			}
		}
	}
}

func TestClampOtherVerdicts(t *testing.T) {
	tr := newTree(t, treeConfig{})
	m := tr.query("topl.zone.test.", dns.TypeA)
	inflate(m)
	m.AuthenticatedData = true
	m.Extra = []dns.RR{rr(t, "ns.invalid. 300 IN A 203.0.113.1")}
	v, result, out := clamped(t, tr, tr.options(), m, Insecure)
	want := m.Copy()
	want.AuthenticatedData = false
	// The alias verified on the way, so its TTL is held to the signature's.
	for _, r := range want.Answer[:2] {
		r.Header().Ttl = 300
	}
	if out.String() != want.String() {
		t.Errorf("insecure changed:\n%s", out)
	}
	if v.Clamp(m, Result{}) != nil || v.Clamp(nil, result) != nil {
		t.Error("bogus or nil response not refused")
	}
}
