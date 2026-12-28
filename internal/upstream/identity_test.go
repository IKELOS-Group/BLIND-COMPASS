package upstream

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"blind-compass/internal/upstream/upstreamtest"
)

func TestRefreshedEntryKeepsItsTagOnlyWithTheSameIdentity(t *testing.T) {
	key, otherKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	dc := func(addr string, k []byte, provider string) string {
		return upstreamtest.DNSCryptStamp(addr, k, "2.dnscrypt-cert."+provider)
	}
	relay := upstreamtest.RelayStamp
	target := upstreamtest.ODoHTargetStamp
	orelay := func(host, path string) string { return upstreamtest.ODoHRelayStamp("", host, path) }

	type change struct {
		name      string
		now       []string // refreshed stamps; none means the entry was removed
		kept      string   // the stamp in use afterwards
		identical bool     // false: withheld and counted
	}
	kinds := []struct {
		name, list, protocol string
		isRelay              bool
		pinned               string
		changes              []change
	}{
		{name: "dnscrypt resolver", list: listResolvers, protocol: protoDNSCrypt, pinned: dc("192.0.2.1:443", key, "a.test"),
			changes: []change{
				{name: "new address", now: []string{dc("198.51.100.9:8443", key, "a.test")}, kept: dc("198.51.100.9:8443", key, "a.test"), identical: true},
				{name: "new key", now: []string{dc("192.0.2.1:443", otherKey, "a.test")}},
				{name: "new provider name", now: []string{dc("192.0.2.1:443", key, "b.test")}},
				{name: "a matching stamp after a foreign one", now: []string{dc("192.0.2.7:443", otherKey, "a.test"), dc("192.0.2.1:443", key, "a.test")}, kept: dc("192.0.2.1:443", key, "a.test"), identical: true},
				{name: "removed", identical: true},
			}},
		{name: "dnscrypt relay", list: listRelays, protocol: protoDNSCrypt, isRelay: true, pinned: relay("192.0.2.1:443"),
			changes: []change{
				{name: "new port", now: []string{relay("192.0.2.1:5353")}, kept: relay("192.0.2.1:5353"), identical: true},
				{name: "new IP", now: []string{relay("192.0.2.2:443")}},
				{name: "removed", identical: true},
			}},
		{name: "odoh target", list: listODoHServers, protocol: protoODoH, pinned: target("a.test", "/q"),
			changes: []change{
				{name: "new port and path", now: []string{target("A.test:8443", "/other")}, kept: target("A.test:8443", "/other"), identical: true},
				{name: "new host", now: []string{target("b.test", "/q")}},
			}},
		{name: "odoh relay", list: listODoHRelays, protocol: protoODoH, isRelay: true, pinned: orelay("a.test", "/p"),
			changes: []change{
				{name: "new path", now: []string{orelay("a.test", "/other")}, kept: orelay("a.test", "/other"), identical: true},
				{name: "new host", now: []string{orelay("a.test.evil.test", "/p")}},
			}},
	}
	parse := func(t *testing.T, stamps ...string) (out []Stamp) {
		for _, s := range stamps {
			st, err := ParseStamp(s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, st)
		}
		return out
	}
	offline := &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("offline") },
	}}
	for _, k := range kinds {
		for _, c := range k.changes {
			t.Run(k.name+"/"+c.name, func(t *testing.T) {
				e, err := New(Options{ListBaseURL: "http://127.0.0.1:0/"})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				entry := []curatedEntry{{Name: "x", Protocol: k.protocol, Operator: "op"}}
				e.mu.Lock()
				e.curated = curated{Resolvers: entry}
				if k.isRelay {
					e.curated = curated{Relays: entry}
				}
				e.set.protocols = []string{protoDNSCrypt, protoODoH}
				e.pinned = map[string]signedList{k.list: {entries: map[string][]Stamp{"x": parse(t, k.pinned)}}}
				e.lists = map[string]signedList{k.list: {entries: map[string][]Stamp{"x": parse(t, c.now...)}}}
				e.mu.Unlock()

				err = e.RefreshLists(t.Context(), offline)
				counted := err != nil && strings.Contains(err.Error(), "1 curated entry")

				e.mu.Lock()
				got := e.resolvers
				if k.isRelay {
					got = e.relays
				}
				e.mu.Unlock()
				var want []Stamp
				if c.kept != "" {
					want = parse(t, c.kept)
				}
				if len(got) != len(want) || (len(got) == 1 && (got[0].stamp.Addr != want[0].Addr || got[0].stamp.Host != want[0].Host ||
					got[0].stamp.Path != want[0].Path || got[0].operator != "op")) {
					t.Fatalf("in use: %d servers, want %d", len(got), len(want))
				}
				visible := false
				for _, r := range e.Status().Routes {
					if (r.Resolver == "x" || r.Relay == "x") && strings.Contains(r.Reason, "identity") {
						visible = true
					}
				}
				if counted == c.identical || visible == c.identical {
					t.Fatalf("counted %v, visible %v", counted, visible)
				}
			})
		}
	}
}
