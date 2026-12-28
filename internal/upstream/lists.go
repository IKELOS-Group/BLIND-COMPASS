package upstream

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"blind-compass/internal/model"
	"blind-compass/internal/tunnelhttp"

	"github.com/jedisct1/go-minisign"
)

//go:embed bootstrap/*.md bootstrap/*.minisig bootstrap/curated.json
var bootstrapFS embed.FS

const (
	listPublicKey = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
	listBaseURL   = "https://download.dnscrypt.info/resolvers-list/v3/"

	listResolvers   = "public-resolvers.md"
	listRelays      = "relays.md"
	listODoHServers = "odoh-servers.md"
	listODoHRelays  = "odoh-relays.md"

	maxListBytes = 2 << 20
	maxSigBytes  = 4 << 10
)

var listNames = []string{listResolvers, listRelays, listODoHServers, listODoHRelays}

// signedList is one verified list: entry name to its stamps.
type signedList struct {
	timestamp int64
	entries   map[string][]Stamp
}

// verifyList checks the minisign signature, including the trusted comment, and
// that the comment names this list so one signed list cannot replace another.
func verifyList(key, name string, data, sig []byte) (signedList, error) {
	pk, err := minisign.NewPublicKey(key)
	if err != nil {
		return signedList{}, err
	}
	s, err := minisign.DecodeSignature(string(sig))
	if err != nil {
		return signedList{}, fmt.Errorf("%s: %w", name, err)
	}
	if ok, err := pk.Verify(data, s); !ok {
		return signedList{}, fmt.Errorf("%s: signature rejected: %w", name, err)
	}
	l := signedList{timestamp: -1}
	var file string
	for _, f := range strings.Fields(strings.TrimPrefix(s.TrustedComment, "trusted comment:")) {
		if v, ok := strings.CutPrefix(f, "timestamp:"); ok {
			if l.timestamp, err = strconv.ParseInt(v, 10, 64); err != nil {
				return signedList{}, fmt.Errorf("%s: bad signature timestamp", name)
			}
		}
		if v, ok := strings.CutPrefix(f, "file:"); ok {
			file = v
		}
	}
	if l.timestamp < 0 || file != name {
		return signedList{}, fmt.Errorf("%s: trusted comment lacks a timestamp or names another file", name)
	}
	l.entries = parseList(data)
	if len(l.entries) == 0 {
		return signedList{}, fmt.Errorf("%s: no usable stamps", name)
	}
	return l, nil
}

func parseList(data []byte) map[string][]Stamp {
	out := map[string][]Stamp{}
	name := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if n, ok := strings.CutPrefix(line, "## "); ok {
			name = strings.TrimSpace(n)
			continue
		}
		if name == "" || !strings.HasPrefix(line, "sdns://") {
			continue
		}
		if st, err := ParseStamp(line); err == nil {
			out[name] = append(out[name], st)
		}
	}
	return out
}

func embeddedLists(key string) (map[string]signedList, error) {
	out := map[string]signedList{}
	for _, name := range listNames {
		data, err := bootstrapFS.ReadFile("bootstrap/" + name)
		if err != nil {
			return nil, err
		}
		sig, err := bootstrapFS.ReadFile("bootstrap/" + name + ".minisig")
		if err != nil {
			return nil, err
		}
		if out[name], err = verifyList(key, name, data, sig); err != nil {
			return nil, fmt.Errorf("embedded %w", err)
		}
	}
	return out, nil
}

// server is one hop candidate: a stamp plus the operator that runs it.
type server struct {
	name         string
	operator     string // normalised; "" is unknown and never admitted
	jurisdiction string
	stamp        Stamp
}

func (s *server) protocol() string {
	switch s.stamp.Proto {
	case StampDNSCrypt, StampDNSCryptRelay:
		return protoDNSCrypt
	case StampODoHTarget, StampODoHRelay:
		return protoODoH
	}
	return protoDoH
}

type curatedEntry struct {
	Name         string `json:"name"`
	Protocol     string `json:"protocol"`
	Operator     string `json:"operator"`
	Jurisdiction string `json:"jurisdiction"`
}

type curated struct {
	Resolvers []curatedEntry `json:"resolvers"`
	Relays    []curatedEntry `json:"relays"`
}

func loadCurated() (curated, error) {
	var c curated
	b, err := bootstrapFS.ReadFile("bootstrap/curated.json")
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("curated.json: %w", err)
	}
	return c, nil
}

// eligibleStamps returns the stamps of the wanted type, skipping IPv6.
func eligibleStamps(stamps []Stamp, proto byte) (out []Stamp) {
	for _, st := range stamps {
		if st.Proto != proto {
			continue
		}
		if ap, err := netip.ParseAddrPort(st.Addr); err == nil && ap.Addr().Is6() {
			continue
		}
		out = append(out, st)
	}
	return out
}

// sameIdentity reports whether two stamps of one type name the same party:
// whatever may move (address, port, path) is ignored, whatever proves who runs
// the server is not.
func sameIdentity(a, b Stamp) bool {
	switch a.Proto {
	case StampDNSCrypt:
		return a.ProviderName == b.ProviderName && bytes.Equal(a.PublicKey, b.PublicKey)
	case StampDNSCryptRelay:
		x, errX := netip.ParseAddrPort(a.Addr)
		y, errY := netip.ParseAddrPort(b.Addr)
		return errX == nil && errY == nil && x.Addr().Unmap() == y.Addr().Unmap()
	case StampODoHTarget, StampODoHRelay:
		x, _ := hostPort(a.Host)
		y, _ := hostPort(b.Host)
		return strings.EqualFold(x, y)
	}
	return false
}

// builtinServers joins the signed stamps with the curated operator tags: only
// curated names are eligible, and only while the entry is still the server the
// tag was written for, as the embedded (pinned) lists describe it. A list may
// reuse a name for someone else's server, which would let two hops of one
// operator be paired. Such entries are returned as withheld.
func builtinServers(c curated, pinned, lists map[string]signedList) (resolvers, relays []*server, withheld []model.RouteStatus) {
	join := func(entries []curatedEntry, isRelay bool, dnscryptList, odohList string, dnscryptType, odohType byte) []*server {
		var out []*server
		for _, e := range entries {
			list, typ := dnscryptList, dnscryptType
			switch e.Protocol {
			case protoDNSCrypt:
			case protoODoH:
				list, typ = odohList, odohType
			default:
				continue
			}
			op := normOperator(e.Operator)
			stamps := eligibleStamps(lists[list].entries[e.Name], typ)
			if op == "" || len(stamps) == 0 {
				continue
			}
			known := eligibleStamps(pinned[list].entries[e.Name], typ)
			i := slices.IndexFunc(stamps, func(st Stamp) bool {
				return slices.ContainsFunc(known, func(k Stamp) bool { return sameIdentity(st, k) })
			})
			if i < 0 {
				w := model.RouteStatus{
					RouteInfo: model.RouteInfo{Protocol: e.Protocol},
					State:     routeQuarantined,
					Reason:    "not used: identity differs from the embedded list, so the curated operator tag cannot be trusted",
				}
				if isRelay {
					w.Relay, w.RelayOperator = e.Name, op
				} else {
					w.Resolver, w.ResolverOperator = e.Name, op
				}
				withheld = append(withheld, w)
				continue
			}
			out = append(out, &server{name: e.Name, operator: op, jurisdiction: normJurisdiction(e.Jurisdiction), stamp: stamps[i]})
		}
		return out
	}
	resolvers = join(c.Resolvers, false, listResolvers, listODoHServers, StampDNSCrypt, StampODoHTarget)
	relays = join(c.Relays, true, listRelays, listODoHRelays, StampDNSCryptRelay, StampODoHRelay)
	return resolvers, relays, withheld
}

func fetchLimited(ctx context.Context, c *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return b, nil
}

// RefreshLists downloads the signed lists with client, which must be a tunnel
// client. A list that fails to download or verify, or is older than the one in
// use, is skipped and the last good copy stays.
func (e *Engine) RefreshLists(ctx context.Context, client *http.Client) error {
	if err := tunnelhttp.CheckClient(client); err != nil {
		return fmt.Errorf("refresh lists: %w", err)
	}
	var errs []error
	fresh := map[string]signedList{}
	for _, name := range listNames {
		data, err := fetchLimited(ctx, client, e.listBase+name, maxListBytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("refresh %s: %w", name, err))
			continue
		}
		sig, err := fetchLimited(ctx, client, e.listBase+name+".minisig", maxSigBytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("refresh %s: %w", name, err))
			continue
		}
		l, err := verifyList(e.listKey, name, data, sig)
		if err != nil {
			errs = append(errs, fmt.Errorf("refresh %w", err))
			continue
		}
		fresh[name] = l
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for name, l := range fresh {
		if l.timestamp < e.lists[name].timestamp {
			errs = append(errs, fmt.Errorf("refresh %s: rollback rejected", name))
			continue
		}
		e.lists[name] = l
	}
	e.rebuildLocked()
	for _, t := range e.tunnels {
		e.startFillLocked(t)
	}
	if n := len(e.withheld); n > 0 {
		noun := "entries"
		if n == 1 {
			noun = "entry"
		}
		errs = append(errs, fmt.Errorf("refresh lists: applied, but %d curated %s changed identity and will not be used", n, noun))
	}
	return errors.Join(errs...)
}
