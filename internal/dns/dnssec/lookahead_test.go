package dnssec

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A deep name must not fan out into a fetch for every label at once.
func TestPrefetchLooksThreeUncachedLabelsAhead(t *testing.T) {
	v := New(Options{})
	requested := func(target string) []string {
		s := v.newSession(t.Context(), func(ctx context.Context, _ string, _ uint16) (*dns.Msg, error) {
			return nil, errors.New("not needed")
		})
		defer s.cancel()
		s.prefetch(target, "")
		var out []string
		for k := range s.futures {
			out = append(out, k.owner+" "+dns.TypeToString[k.rtype])
		}
		slices.Sort(out)
		return out
	}
	deep := "g.f.e.d.c.b.a."
	want := []string{
		". DNSKEY", "a. DNSKEY", "a. DS", "b.a. DNSKEY", "b.a. DS", "c.b.a. DNSKEY", "c.b.a. DS",
	}
	if got := requested(deep); !slices.Equal(got, want) {
		t.Fatalf("cold: %v", got)
	}

	// The window starts again below the deepest zone known to be secure.
	later := time.Now().Add(time.Hour)
	v.cache.put(cacheKey{"c.b.a.", dns.TypeDS}, &entry{state: dsSecure, expires: later}, time.Now())
	got := requested(deep)
	for name, fetched := range map[string]bool{"d.c.b.a. DS": true, "f.e.d.c.b.a. DS": true, "g.f.e.d.c.b.a. DS": false} {
		if slices.Contains(got, name) != fetched {
			t.Errorf("below a cached zone, %s: %v", name, got)
		}
	}
}
