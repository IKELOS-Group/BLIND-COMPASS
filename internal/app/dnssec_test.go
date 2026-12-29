package app

import (
	"context"
	"io"
	"testing"
	"time"

	"blind-compass/internal/model"
)

// A new trust policy must never be installed over a cache filled under the old
// one, so the two are replaced together.
func TestDNSSECChangeReplacesTheCacheWithTheValidator(t *testing.T) {
	a, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	cfg := testConfig("127.0.0.1:0")
	if _, err := a.store.Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	current := func() (cache, validator any) {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		return a.curCache, a.curValidator
	}
	waitFor(t, 5*time.Second, "first configuration", func() bool { c, _ := current(); return c != nil })
	before, was := current()
	cfg.DNSSEC.NegativeTrustAnchors = []string{"corp.example"}
	if _, err := a.store.Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "new validator", func() bool { _, v := current(); return v != was })
	if after, _ := current(); after == before {
		t.Fatal("the cache filled under the old anchors is still installed")
	}
}
