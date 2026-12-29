package dnssec

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// A proof is often consulted twice, and verification is case-sensitive about
// NSEC's next name (RFC 6840 section 5.1).
func TestDenialDoesNotModifyRecords(t *testing.T) {
	tr := newTree(t, treeConfig{})
	z := tr.zones["zone.test."]
	nsec := rr(t, "alias.zone.test. 300 IN NSEC WWW.zone.test. CNAME RRSIG NSEC")
	sets := group(z.signedSet([]dns.RR{nsec}, "alias.zone.test."))
	v := New(tr.options())
	s := v.newSession(t.Context(), tr.server().fetch)
	defer s.cancel()
	for i := range 2 {
		if _, f := s.denial(sets, trust{zone: z.name, keys: []*dns.DNSKEY{z.key}}); f != nil {
			t.Fatalf("use %d: %s", i+1, f.reason)
		}
	}
}

// The example of RFC 4034 section 6.1.
func TestCanonicalOrder(t *testing.T) {
	want := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.",
		"z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, canonicalCompare)
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestDefaultTrustAnchors(t *testing.T) {
	var tags []uint16
	for _, ds := range DefaultTrustAnchors() {
		tags = append(tags, ds.KeyTag)
		if ds.Hdr.Name != "." || ds.Algorithm != 8 || ds.DigestType != 2 || len(ds.Digest) != 64 {
			t.Errorf("%v", ds)
		}
	}
	if !slices.Equal(tags, []uint16{20326, 38696}) {
		t.Error(tags)
	}
	if got := New(Options{}).anchors["."]; len(got) != 2 {
		t.Error(got)
	}
	if supportedDigest(5) || supportedDigest(3) || !supportedDigest(dns.SHA384) {
		t.Error("digest types")
	}
}
