package upstream

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/upstream/upstreamtest"
)

func TestODoHConfigListValidatesEveryEntry(t *testing.T) {
	valid, _ := odohTestConfig(t, odohVersion, odohKEMX25519, odohKDF, odohAES128)
	bad := appendField([]byte{0, odohVersion}, []byte{0, 0x20, 0, 1, 0, 1, 0, 0})
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"trailing garbage", append(append([]byte{}, valid...), 0)},
		{"malformed before valid", append(append([]byte{}, bad...), valid...)},
		{"malformed after valid", append(append([]byte{}, valid...), bad...)},
		{"empty list", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseODoHConfigs(appendField(nil, tc.data)); err == nil || !strings.Contains(err.Error(), "malformed") {
				t.Fatalf("configuration list should be reported as malformed, got %v", err)
			}
		})
	}
}

func TestHTTPSRejectsOversizedResponseBeforeStatus(t *testing.T) {
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			addr := startHTTPS(t, ca, "https.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write(make([]byte, maxDNSPacket+1025))
			}))
			ap := netip.MustParseAddrPort(addr)
			h := httpsHop{host: "https.test", port: ap.Port(), addrs: []netip.Addr{ap.Addr()}, path: odohWellKnown}
			body, err := h.get(t.Context(), newDialer("exit", "vpn"), ca.Pool())
			if len(body) != 0 || err == nil || !strings.Contains(err.Error(), "response too large") || isODoHKeyFailure(err) {
				t.Fatalf("oversized response returned %d bytes and error %v", len(body), err)
			}
		})
	}
}

func TestODoHResponsePaddingMustBeZero(t *testing.T) {
	w := newODoHWorld(t)
	a, b := odohExitDialer("a", 1), odohExitDialer("b", 2)
	o := Options{RootCAs: w.ca.Pool()}
	advance := odohTestClock(&o)
	e := newEngine(t, a, o, w.cfg)
	verify(t, e, a)
	eventually(t, "first key fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	verify(t, e, b)
	advance(2 * time.Minute)
	eventually(t, "ODoH is ready", func() bool { return activeODoH(e, b.info.ID) && idle(e) })
	tun, r, set := odohRoute(e, b.info.ID)
	w.target.NonzeroPadding.Store(true)
	_, err := e.send(t.Context(), tun, set, b, r, query("padding.test", dns.TypeA))
	if err == nil || !strings.Contains(err.Error(), "padding") || isODoHKeyFailure(err) {
		t.Fatalf("nonzero response padding should be malformed, got %v", err)
	}
}
