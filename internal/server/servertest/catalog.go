package servertest

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"blind-compass/internal/model"
)

// city is one city of the fake catalog. The first owned of its servers run on
// Mullvad's own hardware.
type city struct {
	country, countryName, code, name string
	servers, owned                   int
	lat, lon                         float64
}

var catalog = []city{
	{"ch", "Switzerland", "zrh", "Zurich", 12, 4, 47.37, 8.54},
	{"se", "Sweden", "got", "Gothenburg", 18, 12, 57.71, 11.97},
	{"se", "Sweden", "sto", "Stockholm", 19, 15, 59.33, 18.07},
	{"us", "USA", "chi", "Chicago", 22, 0, 41.88, -87.63},
	{"us", "USA", "dal", "Dallas", 13, 0, 32.78, -96.80},
	{"us", "USA", "den", "Denver", 11, 0, 39.74, -104.99},
	{"us", "USA", "hou", "Houston", 4, 0, 29.76, -95.37},
	{"us", "USA", "lax", "Los Angeles", 23, 0, 34.05, -118.24},
	{"us", "USA", "nyc", "New York", 24, 3, 40.71, -74.01},
	{"us", "USA", "okc", "Oklahoma City", 3, 3, 35.47, -97.52},
	{"us", "USA", "txc", "McAllen", 2, 0, 26.20, -98.23},
}

// manyCatalog is 15 cities of 8 servers, for the long server list.
var manyCatalog = func() []city {
	out := slices.Clone(catalog)
	out = append(out,
		city{"de", "Germany", "ber", "Berlin", 8, 0, 52.52, 13.40},
		city{"gb", "UK", "lon", "London", 8, 0, 51.51, -0.13},
		city{"nl", "Netherlands", "ams", "Amsterdam", 8, 4, 52.37, 4.90},
		city{"us", "USA", "sea", "Seattle", 8, 0, 47.61, -122.33})
	for i := range out {
		out[i].servers, out[i].owned = 8, min(out[i].owned, 4)
	}
	return out
}()

func locations(cat []city) []model.MullvadLocation {
	out := make([]model.MullvadLocation, len(cat))
	for i, c := range cat {
		out[i] = model.MullvadLocation{Country: c.country, CountryName: c.countryName, City: c.code, CityName: c.name,
			Relays: c.servers, Owned: c.owned, Latitude: c.lat, Longitude: c.lon}
	}
	return out
}

func km(a, b, c, d float64) float64 {
	rad := func(x float64) float64 { return x * math.Pi / 180 }
	h := math.Pow(math.Sin(rad(c-a)/2), 2) + math.Cos(rad(a))*math.Cos(rad(c))*math.Pow(math.Sin(rad(d-b)/2), 2)
	return 2 * 6371 * math.Asin(math.Sqrt(h))
}

// matching lists the catalog servers passing m, in the daemon's terms: a listed
// country or a listed city, narrowed by ownership and distance.
func matching(cat []city, m model.MullvadConfig) []model.ServerStatus {
	var out []model.ServerStatus
	for ci, c := range cat {
		placed := len(m.Countries)+len(m.Cities) == 0 || slices.Contains(m.Countries, c.country) || slices.Contains(m.Cities, c.code)
		if !placed || (m.MaxDistanceKM > 0 && km(m.Latitude, m.Longitude, c.lat, c.lon) > m.MaxDistanceKM) {
			continue
		}
		for i := range c.servers {
			owned := i < c.owned
			if m.OwnedOnly && !owned {
				continue
			}
			port := m.Port
			if port == 0 {
				port = 51820
			}
			out = append(out, model.ServerStatus{
				Name: fmt.Sprintf("%s-%s-wg-%03d", c.country, c.code, i+1), Operator: "mullvad", Mullvad: true,
				Country: c.country, City: c.code, CityName: c.name, Owned: owned,
				Endpoint: fmt.Sprintf("192.0.2.%d:%d", (ci*20+i)%250+1, port), State: model.ServerIdle,
			})
		}
	}
	// The demo's home cities come first, so the first match is a Dallas server.
	rank := func(s model.ServerStatus) string {
		if s.City == "dal" {
			return ""
		}
		return s.Country + s.City
	}
	slices.SortStableFunc(out, func(a, b model.ServerStatus) int { return strings.Compare(rank(a), rank(b)) })
	return out
}

func mullvadOn(c model.VPNConfig) bool { return c.Mullvad != nil && !c.Mullvad.Disabled }

func profileServers(c model.VPNConfig) []model.ServerStatus {
	var out []model.ServerStatus
	for _, p := range c.Profiles {
		if !p.Disabled {
			out = append(out, model.ServerStatus{Name: p.Name, Operator: p.Operator, Endpoint: p.Endpoint, State: model.ServerIdle})
		}
	}
	return out
}

func preview(cat []city, c model.VPNConfig) model.ServerPreview {
	p := model.ServerPreview{Without: []model.FilterEffect{}, Unknown: []string{}, Locations: []model.MullvadLocation{}}
	p.Profiles = len(profileServers(c))
	p.Servers = p.Profiles
	if !mullvadOn(c) {
		return p
	}
	m := *c.Mullvad
	found := matching(cat, m)
	p.Servers += len(found)
	for _, l := range locations(cat) {
		l.Relays, l.Owned = 0, 0
		for _, s := range found {
			if s.Country == l.Country && s.City == l.City {
				l.Relays++
				if s.Owned {
					l.Owned++
				}
			}
		}
		if l.Relays > 0 {
			p.Locations = append(p.Locations, l)
		}
	}
	without := func(filter string, set bool, change func(*model.MullvadConfig)) {
		if set {
			x := m
			change(&x)
			p.Without = append(p.Without, model.FilterEffect{Filter: filter, Servers: len(matching(cat, x))})
		}
	}
	without("places", len(m.Countries)+len(m.Cities) > 0, func(x *model.MullvadConfig) { x.Countries, x.Cities = nil, nil })
	without("owned_only", m.OwnedOnly, func(x *model.MullvadConfig) { x.OwnedOnly = false })
	without("distance", m.MaxDistanceKM > 0, func(x *model.MullvadConfig) { x.MaxDistanceKM = 0 })
	for _, want := range m.Countries {
		if !slices.ContainsFunc(cat, func(x city) bool { return x.country == want }) {
			p.Unknown = append(p.Unknown, want)
		}
	}
	for _, want := range m.Cities {
		if !slices.ContainsFunc(cat, func(x city) bool { return x.code == want }) {
			p.Unknown = append(p.Unknown, want)
		}
	}
	return p
}
