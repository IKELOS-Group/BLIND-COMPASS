package vpn

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"blind-compass/internal/model"
	"blind-compass/internal/tunnelhttp"
)

const (
	mullvadRelaysURL  = "https://api.mullvad.net/app/v1/relays"
	maxCatalogBytes   = 8 << 20
	mullvadPort       = 51820
	mullvadOperator   = "mullvad"
	mullvadCountryISO = "SE"
)

//go:embed bootstrap/mullvad_relays.json.gz
var embeddedRelays []byte

type location struct {
	Country   string  `json:"country"`
	City      string  `json:"city"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

type relay struct {
	Hostname  string `json:"hostname"`
	Location  string `json:"location"` // "us-dal"
	Active    bool   `json:"active"`
	Owned     bool   `json:"owned"`
	IPv4      string `json:"ipv4_addr_in"`
	PublicKey string `json:"public_key"`
}

type relayList struct {
	Locations map[string]location `json:"locations"`
	Wireguard struct {
		Relays []relay `json:"relays"`
	} `json:"wireguard"`
}

// catalog holds the last good Mullvad relay list.
type catalog struct{ list atomic.Pointer[relayList] }

func newCatalog() (*catalog, error) {
	zr, err := gzip.NewReader(bytes.NewReader(embeddedRelays))
	if err != nil {
		return nil, fmt.Errorf("embedded relay list: %w", err)
	}
	l, err := decodeRelays(zr)
	if err != nil {
		return nil, fmt.Errorf("embedded relay list: %w", err)
	}
	c := &catalog{}
	c.list.Store(l)
	return c, nil
}

// decodeRelays parses a size-limited list and keeps only usable relays.
func decodeRelays(r io.Reader) (*relayList, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxCatalogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(data) > maxCatalogBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxCatalogBytes)
	}
	var l relayList
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	l.Wireguard.Relays = slices.DeleteFunc(l.Wireguard.Relays, func(r relay) bool {
		ip, err := netip.ParseAddr(r.IPv4)
		_, known := l.Locations[r.Location]
		return r.Hostname == "" || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() ||
			ip.IsPrivate() || !known || checkKey(r.PublicKey) != nil
	})
	if !slices.ContainsFunc(l.Wireguard.Relays, func(r relay) bool { return r.Active }) {
		return nil, errors.New("no usable active relays")
	}
	return &l, nil
}

// refresh replaces the list with the one fetched through hc, which must dial
// through a tunnel. Any failure keeps the current list.
func (c *catalog) refresh(ctx context.Context, hc *http.Client) error {
	if err := tunnelhttp.CheckClient(hc); err != nil {
		return fmt.Errorf("refresh relay list: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mullvadRelaysURL, nil)
	if err != nil {
		return fmt.Errorf("refresh relay list: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("refresh relay list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("refresh relay list: HTTP %d", resp.StatusCode)
	}
	l, err := decodeRelays(resp.Body)
	if err != nil {
		return fmt.Errorf("refresh relay list: %w", err)
	}
	c.list.Store(l)
	return nil
}

// candidates returns one endpoint per matching server in this node's share, all
// using the user's single key (still sealed).
func (c *catalog) candidates(m model.MullvadConfig, haMode string) ([]candidate, error) {
	if _, err := parseAddresses(m.Addresses); err != nil {
		return nil, fmt.Errorf("mullvad: %w", err)
	}
	if m.PrivateKey == "" {
		return nil, errors.New("mullvad: private_key is required")
	}
	if err := validateMullvadFilters(m); err != nil {
		return nil, err
	}
	port := m.Port
	if port == 0 {
		port = mullvadPort
	}
	portString := strconv.Itoa(port)
	l := c.list.Load()
	var out []candidate
	for _, r := range mullvadShare(l.matching(m), haMode) {
		loc := l.Locations[r.Location]
		country, city, _ := strings.Cut(r.Location, "-")
		n := newCandidate(model.WireGuardProfile{
			Name:         r.Hostname,
			Operator:     mullvadOperator,
			Jurisdiction: mullvadCountryISO,
			PrivateKey:   m.PrivateKey,
			PublicKey:    r.PublicKey,
			Endpoint:     net.JoinHostPort(r.IPv4, portString),
			Addresses:    m.Addresses,
		}, loc.City, country, true)
		n.cityCode, n.owned = city, r.Owned
		out = append(out, n)
	}
	return out, nil
}

func mullvadHalf(hostname string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(hostname)))
	return int(h.Sum32() & 1)
}

func allowsMullvadServer(hostname, haMode string) bool {
	switch haMode {
	case model.HAPrimary:
		return mullvadHalf(hostname) == 0
	case model.HASecondary:
		return mullvadHalf(hostname) == 1
	default:
		return true
	}
}

func mullvadShare(matches []relay, haMode string) []relay {
	return slices.DeleteFunc(matches, func(r relay) bool {
		return !allowsMullvadServer(r.Hostname, haMode)
	})
}

func validateMullvadFilters(m model.MullvadConfig) error {
	if m.Port < 0 || m.Port > 65535 {
		return fmt.Errorf("mullvad: port %d is out of range", m.Port)
	}
	if m.MaxDistanceKM > 0 && m.Latitude == 0 && m.Longitude == 0 {
		return errors.New("mullvad: max_distance_km needs latitude and longitude")
	}
	return nil
}

// matching accepts either a listed country or a listed city. Empty place
// lists match everywhere. Ownership and distance further narrow the result.
func (l *relayList) matching(m model.MullvadConfig) []relay {
	var out []relay
	places := len(m.Countries) > 0 || len(m.Cities) > 0
	for _, r := range l.Wireguard.Relays {
		if !r.Active || m.OwnedOnly && !r.Owned {
			continue
		}
		country, city, _ := strings.Cut(r.Location, "-")
		if places && !containsFold(m.Countries, country) && !containsFold(m.Cities, city) && !containsFold(m.Cities, r.Location) {
			continue
		}
		loc := l.Locations[r.Location]
		if m.MaxDistanceKM > 0 && haversineKM(m.Latitude, m.Longitude, loc.Latitude, loc.Longitude) > m.MaxDistanceKM {
			continue
		}
		out = append(out, r)
	}
	return out
}

// locations summarizes active relays by country and city for UI pickers.
func (c *catalog) locations() []model.MullvadLocation {
	l := c.list.Load()
	return l.locations(l.matching(model.MullvadConfig{}))
}

func (l *relayList) locations(relays []relay) []model.MullvadLocation {
	counts := make(map[string]model.MullvadLocation)
	for _, r := range relays {
		n := counts[r.Location]
		n.Relays++
		if r.Owned {
			n.Owned++
		}
		counts[r.Location] = n
	}
	out := make([]model.MullvadLocation, 0, len(counts))
	for code, n := range counts {
		loc := l.Locations[code]
		country, city, _ := strings.Cut(code, "-")
		countryName := loc.Country
		if countryName == "" {
			countryName = strings.ToUpper(country)
		}
		n.Country, n.CountryName = country, countryName
		n.City, n.CityName = city, loc.City
		n.Latitude, n.Longitude = loc.Latitude, loc.Longitude
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b model.MullvadLocation) int {
		if a.Country != b.Country {
			return strings.Compare(a.Country, b.Country)
		}
		return strings.Compare(a.City, b.City)
	})
	return out
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(v, s) })
}

func haversineKM(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKM = 6371
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat, dLon := rad(lat2-lat1), rad(lon2-lon1)
	a := math.Pow(math.Sin(dLat/2), 2) + math.Cos(rad(lat1))*math.Cos(rad(lat2))*math.Pow(math.Sin(dLon/2), 2)
	return 2 * earthRadiusKM * math.Asin(math.Min(1, math.Sqrt(a)))
}
