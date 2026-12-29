package upstream

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestEmbeddedLists(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Configure(model.UpstreamConfig{Protocols: []string{"dnscrypt", "odoh"}}); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	odohResolverOps := map[string]bool{}
	odohRelayOps := map[string]bool{}
	for _, s := range e.resolvers {
		if s.operator == "" {
			t.Fatalf("%s has no operator", s.name)
		}
		count["resolver "+s.protocol()]++
		if s.protocol() == protoODoH {
			odohResolverOps[s.operator] = true
		}
	}
	for _, s := range e.relays {
		count["relay "+s.protocol()]++
		if s.protocol() == protoODoH {
			odohRelayOps[s.operator] = true
		}
	}
	t.Log(count)
	if count["resolver dnscrypt"] < 100 || count["relay dnscrypt"] < 100 ||
		count["resolver odoh"] < 80 || count["relay odoh"] < 3 ||
		len(odohResolverOps) < 4 || len(odohRelayOps) < 3 {
		t.Fatalf("too few built-ins: %v (odoh ops: resolvers=%d relays=%d)", count, len(odohResolverOps), len(odohRelayOps))
	}
	if len(e.withheld) != 0 {
		t.Fatalf("embedded curated entries withheld: %+v", e.withheld)
	}

	data, _ := bootstrapFS.ReadFile("bootstrap/" + listRelays)
	sig, _ := bootstrapFS.ReadFile("bootstrap/" + listRelays + ".minisig")
	if _, err := verifyList(listPublicKey, listRelays, data, sig); err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(data)
	bad[len(bad)/2] ^= 1
	if _, err := verifyList(listPublicKey, listRelays, bad, sig); err == nil {
		t.Fatal("tampered list accepted")
	}
	forged := []byte(strings.Replace(string(sig), "timestamp:1", "timestamp:2", 1))
	if _, err := verifyList(listPublicKey, listRelays, data, forged); err == nil {
		t.Fatal("tampered trusted comment accepted")
	}
	if _, err := verifyList(listPublicKey, listResolvers, data, sig); err == nil {
		t.Fatal("list accepted under another name")
	}
}

func TestStamps(t *testing.T) {
	st, err := ParseStamp(upstreamtest.ODoHRelayStamp("", "relay.test:8443", "/proxy"))
	if err != nil || st.Proto != StampODoHRelay || st.Host != "relay.test:8443" || st.Path != "/proxy" || st.Addr != "" {
		t.Fatalf("%+v %v", st, err)
	}
	st, err = ParseStamp(upstreamtest.RelayStamp("127.0.0.1"))
	if err != nil || st.Addr != "127.0.0.1:443" {
		t.Fatalf("%+v %v", st, err)
	}
	for _, s := range []string{"", "sdns://", "sdns://AQ", "https://x", upstreamtest.RelayStamp("relay.test:443"),
		upstreamtest.DNSCryptStamp("127.0.0.1:1", []byte("short"), "x")} {
		if _, err := ParseStamp(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestRefreshLists(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte("testkey1")
	key := base64.StdEncoding.EncodeToString(slices.Concat([]byte("Ed"), keyID, pub))

	var mu sync.Mutex
	files := map[string][]byte{}
	publish := func(ts int64, stamp string) {
		mu.Lock()
		defer mu.Unlock()
		for _, name := range listNames {
			data := []byte("## entry\n\n" + stamp + "\n")
			sig := ed25519.Sign(priv, data)
			comment := fmt.Sprintf("timestamp:%d\tfile:%s", ts, name)
			global := ed25519.Sign(priv, slices.Concat(sig, []byte(comment)))
			files["/"+name] = data
			files["/"+name+".minisig"] = []byte("untrusted comment: test\n" +
				base64.StdEncoding.EncodeToString(slices.Concat([]byte("Ed"), keyID, sig)) + "\n" +
				"trusted comment: " + comment + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Write(files[r.URL.Path])
	}))
	defer srv.Close()

	e, err := New(Options{ListBaseURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.listKey = key
	for name, l := range e.lists {
		l.timestamp = 100
		e.lists[name] = l
	}
	current := func() string { return e.lists[listRelays].entries["entry"][0].Addr }
	refresh := func() error { return e.RefreshLists(context.Background(), srv.Client()) }

	publish(200, upstreamtest.RelayStamp("127.0.0.1:1"))
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	publish(150, upstreamtest.RelayStamp("127.0.0.1:2"))
	if err := refresh(); err == nil || !strings.Contains(err.Error(), "rollback") || current() != "127.0.0.1:1" {
		t.Fatalf("rollback: %v %s", err, current())
	}
	publish(300, upstreamtest.RelayStamp("127.0.0.1:3"))
	mu.Lock()
	files["/"+listRelays] = append(files["/"+listRelays], '\n')
	mu.Unlock()
	if err := refresh(); err == nil || current() != "127.0.0.1:1" {
		t.Fatalf("tampered: %v %s", err, current())
	}
	mu.Lock()
	files["/"+listRelays] = make([]byte, maxListBytes+1)
	mu.Unlock()
	if err := refresh(); err == nil || !strings.Contains(err.Error(), "larger") || current() != "127.0.0.1:1" {
		t.Fatalf("oversize: %v", err)
	}
	if err := e.Configure(model.UpstreamConfig{}); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshListsRefusesDefaultHTTPTransport(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, client := range []*http.Client{nil, {}, {Transport: http.DefaultTransport}} {
		if err := e.RefreshLists(ctx, client); err == nil || !strings.Contains(err.Error(), "tunnel HTTP client") {
			t.Errorf("got %v, want tunnel HTTP client rejection", err)
		}
	}
}
