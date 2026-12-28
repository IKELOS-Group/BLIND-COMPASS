package vpn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"blind-compass/internal/model"
)

func mullvad() model.MullvadConfig {
	return model.MullvadConfig{PrivateKey: "enc:v1:x", Addresses: []string{"10.64.0.2/32"}}
}

func TestCatalogFilters(t *testing.T) {
	c, err := newCatalog()
	if err != nil {
		t.Fatal(err)
	}
	get := func(mod func(*model.MullvadConfig)) []candidate {
		t.Helper()
		m := mullvad()
		mod(&m)
		out, err := c.candidates(m, model.HAStandalone)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := get(func(*model.MullvadConfig) {})
	if len(all) < 400 {
		t.Fatalf("only %d relays", len(all))
	}
	for _, r := range all {
		p := r.profile
		if p.Operator != "mullvad" || p.Jurisdiction != "SE" || p.PrivateKey != "enc:v1:x" || checkPeer(p) != nil {
			t.Fatalf("candidate: %+v", p)
		}
	}
	us := get(func(m *model.MullvadConfig) { m.Countries = []string{"US"} })
	dal := get(func(m *model.MullvadConfig) { m.Cities = []string{"dal"} })
	full := get(func(m *model.MullvadConfig) { m.Cities = []string{"us-dal"}; m.Port = 53 })
	if len(dal) == 0 || len(dal) >= len(us) || len(us) >= len(all) || len(full) != len(dal) {
		t.Fatalf("sizes: all %d us %d dal %d %d", len(all), len(us), len(dal), len(full))
	}
	if dal[0].city != "Dallas, TX" || dal[0].country != "us" || !strings.HasSuffix(full[0].profile.Endpoint, ":53") {
		t.Errorf("candidate: %+v", dal[0])
	}
	if n := len(get(func(m *model.MullvadConfig) { m.OwnedOnly = true })); n == 0 || n >= len(all) {
		t.Errorf("owned: %d", n)
	}
	near := get(func(m *model.MullvadConfig) { m.MaxDistanceKM, m.Latitude, m.Longitude = 400, 32.78, -96.8 })
	for _, r := range near {
		if strings.HasPrefix(r.city, "Chicago") || r.city == "London" {
			t.Errorf("too far: %s", r.city)
		}
	}
	if len(near) < len(dal) {
		t.Errorf("near: %d", len(near))
	}
	m := mullvad()
	m.MaxDistanceKM = 10
	if _, err := c.candidates(m, model.HAStandalone); err == nil {
		t.Error("distance without origin accepted")
	}
	if d := haversineKM(51.5074, -0.1278, 48.8566, 2.3522); d < 330 || d > 355 {
		t.Errorf("London-Paris = %f", d)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCatalogRefresh(t *testing.T) {
	c, err := newCatalog()
	if err != nil {
		t.Fatal(err)
	}
	before := c.list.Load()
	client := func(status int, body string) *http.Client {
		return &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != mullvadRelaysURL {
				t.Errorf("url %s", r.URL)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
	}
	for name, hc := range map[string]*http.Client{
		"nil":      nil,
		"status":   client(500, ""),
		"junk":     client(200, "<html>"),
		"empty":    client(200, `{}`),
		"too big":  client(200, strings.Repeat(" ", maxCatalogBytes+1)),
		"inactive": client(200, `{"locations":{},"wireguard":{"relays":[{"hostname":"x"}]}}`),
	} {
		if c.refresh(context.Background(), hc) == nil {
			t.Errorf("%s: accepted", name)
		}
		if c.list.Load() != before {
			t.Fatalf("%s: replaced the good list", name)
		}
	}
	good, _ := json.Marshal(map[string]any{
		"locations": map[string]any{"us-dal": map[string]any{"city": "Dallas"}},
		"wireguard": map[string]any{"relays": []relay{{
			Hostname: "us-dal-wg-999", Location: "us-dal", Active: true,
			IPv4: "198.51.100.1", PublicKey: "xyPi6+I6c0S+pC51P3ArZwO70QAm9SFSVOp4oyiNHDU=",
		}}},
	})
	if err := c.refresh(context.Background(), client(200, string(good))); err != nil {
		t.Fatal(err)
	}
	if out, err := c.candidates(mullvad(), model.HAStandalone); err != nil || len(out) != 1 {
		t.Fatal(out, err)
	}
	locs := c.locations()
	if len(locs) != 1 || locs[0].Country != "us" || locs[0].City != "dal" || locs[0].CityName != "Dallas" || locs[0].Relays != 1 {
		t.Fatalf("locations after refresh: %+v", locs)
	}
}

func TestCatalogLocationsEmbedded(t *testing.T) {
	c, err := newCatalog()
	if err != nil {
		t.Fatal(err)
	}
	locs := c.locations()
	if len(locs) == 0 {
		t.Fatal("expected embedded Mullvad locations")
	}
	foundDal := false
	for _, loc := range locs {
		if loc.Country == "" || loc.CountryName == "" || loc.City == "" || loc.CityName == "" || loc.Relays <= 0 {
			t.Fatalf("incomplete location entry: %+v", loc)
		}
		if loc.Country == "us" && loc.City == "dal" {
			foundDal = true
		}
	}
	if !foundDal {
		t.Fatal("expected us/dal in embedded Mullvad locations")
	}
}

func TestCatalogRefusesDefaultHTTPTransport(t *testing.T) {
	c, err := newCatalog()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, client := range []*http.Client{nil, {}, {Transport: http.DefaultTransport}} {
		if err := c.refresh(ctx, client); err == nil || !strings.Contains(err.Error(), "tunnel HTTP client") {
			t.Errorf("got %v, want tunnel HTTP client rejection", err)
		}
	}
}

func TestPlaceFiltersAndPreview(t *testing.T) {
	p := newPool(t, &verifier{}, nil)
	l := &relayList{Locations: map[string]location{
		"us-dal": {Country: "United States", City: "Dallas", Latitude: 32.78, Longitude: -96.8},
		"us-nyc": {Country: "United States", City: "New York", Latitude: 40.71, Longitude: -74},
		"ca-tor": {Country: "Canada", City: "Toronto", Latitude: 43.65, Longitude: -79.38},
	}}
	l.Wireguard.Relays = []relay{
		{Hostname: "dal-owned", Location: "us-dal", Active: true, Owned: true},
		{Hostname: "dal-rented", Location: "us-dal", Active: true},
		{Hostname: "nyc", Location: "us-nyc", Active: true, Owned: true},
		{Hostname: "tor", Location: "ca-tor", Active: true},
		{Hostname: "inactive", Location: "us-dal", Owned: true},
	}
	for i := range l.Wireguard.Relays {
		l.Wireguard.Relays[i].IPv4 = "198.51.100.1"
	}
	p.catalog.list.Store(l)

	for _, tt := range []struct {
		name              string
		countries, cities []string
		owned             bool
		want              []string
	}{
		{name: "everywhere", want: []string{"dal-owned", "dal-rented", "nyc", "tor"}},
		{name: "country", countries: []string{"US"}, want: []string{"dal-owned", "dal-rented", "nyc"}},
		{name: "city", cities: []string{"dal"}, want: []string{"dal-owned", "dal-rented"}},
		{name: "qualified city", cities: []string{"US-DAL"}, want: []string{"dal-owned", "dal-rented"}},
		{name: "country or city", countries: []string{"ca"}, cities: []string{"dal"}, want: []string{"dal-owned", "dal-rented", "tor"}},
		{name: "both match once", countries: []string{"us"}, cities: []string{"dal"}, want: []string{"dal-owned", "dal-rented", "nyc"}},
		{name: "neither matches", countries: []string{"ca"}, cities: []string{"nyc"}, want: []string{"nyc", "tor"}},
		{name: "owned narrows union", countries: []string{"ca"}, cities: []string{"us-dal"}, owned: true, want: []string{"dal-owned"}},
		{name: "owned everywhere", owned: true, want: []string{"dal-owned", "nyc"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			draft := model.MullvadConfig{Countries: tt.countries, Cities: tt.cities, OwnedOnly: tt.owned}
			preview, err := p.PreviewServers(model.VPNConfig{Mullvad: &draft})
			if err != nil || preview.Servers != len(tt.want) {
				t.Fatalf("preview without key or addresses: %+v, %v", preview, err)
			}
			draft.PrivateKey, draft.Addresses = mullvad().PrivateKey, mullvad().Addresses
			got, err := p.catalog.candidates(draft, model.HAStandalone)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, c := range got {
				names = append(names, c.profile.Name)
			}
			if !slices.Equal(names, tt.want) {
				t.Fatalf("servers %v, want %v", names, tt.want)
			}
		})
	}

	c := cfg(model.WireGuardProfile{}, model.WireGuardProfile{Disabled: true})
	c.Mullvad = &model.MullvadConfig{
		Countries: []string{"xx"}, Cities: []string{"US-NYC", "mystery"}, OwnedOnly: true,
		MaxDistanceKM: 10, Latitude: 32.78, Longitude: -96.8,
	}
	preview, err := p.PreviewServers(c)
	if err != nil || preview.Servers != 1 || preview.Profiles != 1 || len(preview.Locations) != 0 {
		t.Fatalf("zero Mullvad matches and one invalid enabled profile: %+v, %v", preview, err)
	}
	wantWithout := []model.FilterEffect{{Filter: "places", Servers: 1}, {Filter: "owned_only", Servers: 0}, {Filter: "distance", Servers: 1}}
	if !slices.Equal(preview.Without, wantWithout) || !slices.Equal(preview.Unknown, []string{"xx", "mystery"}) {
		t.Fatalf("preview filter diagnostics: %+v", preview)
	}
	if len(p.Servers()) != 0 {
		t.Fatal("preview changed the pool")
	}
	loc := p.Locations()[1]
	if loc.City != "dal" || loc.Relays != 2 || loc.Owned != 1 || loc.Latitude != 32.78 || loc.Longitude != -96.8 {
		t.Fatalf("Dallas location: %+v", loc)
	}
	c.Mullvad.Cities = []string{"dal"}
	preview, err = p.PreviewServers(c)
	if err != nil || len(preview.Locations) != 1 || preview.Locations[0].Owned != 1 || preview.Locations[0].Relays != 1 {
		t.Fatalf("filtered Dallas location: %+v, %v", preview, err)
	}
	c.Mullvad.Latitude, c.Mullvad.Longitude = 0, 0
	if _, err := p.PreviewServers(c); err == nil {
		t.Fatal("preview accepted a distance without an origin")
	}
	c.Mullvad.MaxDistanceKM, c.Mullvad.Port = 0, 65536
	if _, err := p.PreviewServers(c); err == nil {
		t.Fatal("preview accepted an invalid port")
	}
	c.Mullvad.Disabled = true
	preview, err = p.PreviewServers(c)
	if err != nil || preview.Servers != 1 || len(preview.Locations)+len(preview.Unknown)+len(preview.Without) != 0 {
		t.Fatalf("disabled Mullvad: %+v, %v", preview, err)
	}
}

func TestMullvadHAPartition(t *testing.T) {
	m := mullvad()
	c := cfg(model.WireGuardProfile{
		Name: "own", Operator: "own", PrivateKey: m.PrivateKey, Addresses: m.Addresses,
		PublicKey: "xyPi6+I6c0S+pC51P3ArZwO70QAm9SFSVOp4oyiNHDU=", Endpoint: "198.51.100.1:51820",
	})
	c.Mullvad = &m
	all := make(map[string]bool)
	assigned := make(map[string]string)
	for _, mode := range []string{model.HAStandalone, model.HAPrimary, model.HASecondary} {
		p := newPool(t, &verifier{}, nil)
		// The secondary's list can arrive in a different order.
		if mode == model.HASecondary {
			slices.Reverse(p.catalog.list.Load().Wireguard.Relays)
		}
		if err := p.ConfigureForHA(c, mode); err != nil {
			t.Fatal(err)
		}
		servers := p.Servers()
		if len(servers) < 2 || servers[0].Name != "own" || servers[0].Mullvad {
			t.Fatalf("%s: missing own profile or Mullvad servers", mode)
		}
		for _, s := range servers[1:] {
			if mode == model.HAStandalone {
				all[s.Name] = true
				continue
			}
			if !all[s.Name] || assigned[s.Name] != "" {
				t.Fatalf("%s: unexpected or overlapping server %s", mode, s.Name)
			}
			want := 0
			if mode == model.HASecondary {
				want = 1
			}
			if mullvadHalf(s.Name) != want || mullvadHalf(strings.ToUpper(s.Name)) != want {
				t.Errorf("%s: wrong half for %s", mode, s.Name)
			}
			assigned[s.Name] = mode
		}
		preview, err := p.PreviewServers(c)
		if err != nil || preview.Servers != len(servers) || preview.Profiles != 1 {
			t.Fatalf("%s: preview %+v, err %v", mode, preview, err)
		}
		if mode == model.HAStandalone {
			if preview.MullvadTotal != nil || len(all) != len(p.catalog.list.Load().matching(m)) {
				t.Fatalf("standalone: preview %+v, servers %d", preview, len(all))
			}
		} else if preview.MullvadTotal == nil || *preview.MullvadTotal != len(all) {
			t.Fatalf("%s: preview %+v, want %d total Mullvad matches", mode, preview, len(all))
		}
	}
	if len(assigned) != len(all) {
		t.Fatalf("pair uses %d of %d Mullvad servers", len(assigned), len(all))
	}
}

func TestEmptyMullvadShare(t *testing.T) {
	p := newPool(t, &verifier{}, nil)
	l := &relayList{Locations: map[string]location{"us-dal": {}, "us-nyc": {}}}
	l.Wireguard.Relays = []relay{
		{Hostname: "us-dal-wg-001", Location: "us-dal", Active: true, IPv4: "198.51.100.1"},
		{Hostname: "us-nyc-wg-001", Location: "us-nyc", Active: true, IPv4: "198.51.100.2"},
	}
	p.catalog.list.Store(l)
	m := mullvad()
	m.Cities = []string{"dal"}
	c := model.VPNConfig{Mullvad: &m}
	if err := p.ConfigureForHA(c, model.HASecondary); err != nil {
		t.Fatal(err)
	}
	if servers := p.Servers(); len(servers) != 0 {
		t.Fatalf("empty share lists servers: %+v", servers)
	}
	assertTestError(t, p, "us-dal-wg-001", model.ErrUnknownServer)
	preview, err := p.PreviewServers(c)
	if err != nil || preview.Servers != 0 || preview.MullvadTotal == nil || *preview.MullvadTotal != 1 ||
		!strings.Contains(preview.MullvadNoMatch, "HA pair shares") || !strings.Contains(preview.MullvadNoMatch, "share is empty") {
		t.Fatalf("empty share: %+v, %v", preview, err)
	}
	if want := []model.FilterEffect{{Filter: "places", Servers: 1}}; !slices.Equal(preview.Without, want) {
		t.Fatalf("local filter counts: %+v, want %+v", preview.Without, want)
	}
	m.Cities = []string{"missing"}
	preview, err = p.PreviewServers(c)
	if err != nil || preview.Servers != 0 || preview.MullvadTotal == nil || *preview.MullvadTotal != 0 || preview.MullvadNoMatch != "" {
		t.Fatalf("no matching servers: %+v, %v", preview, err)
	}
}
