//go:build interop

package upstream

// Live vetting of every ODoH target and relay in the signed DNSCrypt v3 lists
// using blind-compass's own ODoH client, strict config parser, and ASN table.
// Never part of a normal test run:
//
//	go test -tags interop -run TestVetODoH -v ./internal/upstream
//
// Optional environment variables:
//   BC_ODOH_LIST_DIR  directory containing odoh-servers.md, odoh-relays.md and
//                     their .minisig files (defaults to embedded bootstrapFS).
//   BC_ODOH_DNS       DNS server (host:port) for unfiltered hostname lookups
//                     (defaults to "1.1.1.1:53"; set "system" for OS resolver).
//   BC_ODOH_ONLY      comma-separated subset of entry names to vet.
//   BC_ODOH_QUERIES   queries per server/target check (defaults to 5).
//   BC_ODOH_VET_OUT   path to write full JSON vetting results.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/netasn"
)

const (
	stampPropDNSSEC   uint64 = 1 << 0
	stampPropNoLog    uint64 = 1 << 1
	stampPropNoFilter uint64 = 1 << 2
	stampPropsWanted         = stampPropDNSSEC | stampPropNoLog | stampPropNoFilter
)

type vetListEntry struct {
	Name        string
	Description string
	RawStamps   []string
}

type vetRelayTargetCheck struct {
	Target     string    `json:"target"`
	Operator   string    `json:"operator"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	Latencies  []float64 `json:"latencies_ms,omitempty"`
	MedianMS   float64   `json:"median_ms,omitempty"`
	Successes  int       `json:"successes"`
	Attempts   int       `json:"attempts"`
	DNSSECSeen bool      `json:"dnssec_seen,omitempty"`
}

type vetResult struct {
	Kind           string                `json:"kind"` // "target" or "relay"
	Name           string                `json:"name"`
	Operator       string                `json:"operator"`
	Jurisdiction   string                `json:"jurisdiction"`
	Host           string                `json:"host"`
	Path           string                `json:"path"`
	Props          uint64                `json:"props"`
	FlagsOK        bool                  `json:"flags_ok"`
	Addrs          []string              `json:"addrs,omitempty"`
	IPv4Addrs      []string              `json:"ipv4_addrs,omitempty"`
	IPv6Addrs      []string              `json:"ipv6_addrs,omitempty"`
	ASNs           []uint32              `json:"asns,omitempty"`
	Prefixes       []string              `json:"prefixes,omitempty"`
	ResolveOK      bool                  `json:"resolve_ok"`
	GlobalASNOK    bool                  `json:"global_asn_ok"`
	TLS13OK        bool                  `json:"tls13_ok"`
	TLSVersion     string                `json:"tls_version,omitempty"`
	ConfigOK       bool                  `json:"config_ok,omitempty"`
	Suite          string                `json:"suite,omitempty"`
	DirectQueryOK  bool                  `json:"direct_query_ok,omitempty"`
	DirectQueryErr string                `json:"direct_query_err,omitempty"`
	DNSSECAD       bool                  `json:"dnssec_ad,omitempty"`
	RelayChecks    []vetRelayTargetCheck `json:"relay_checks,omitempty"`
	LatenciesMS    []float64             `json:"latencies_ms,omitempty"`
	MedianMS       float64               `json:"median_ms,omitempty"`
	Passed         bool                  `json:"passed"`
	FailReasons    []string              `json:"fail_reasons,omitempty"`
	RawErrors      []string              `json:"raw_errors,omitempty"`
}

type vetReport struct {
	ListSource       string      `json:"list_source"`
	RelaysTimestamp  int64       `json:"relays_timestamp"`
	ServersTimestamp int64       `json:"servers_timestamp"`
	TimestampUTC     string      `json:"timestamp_utc"`
	Targets          []vetResult `json:"targets"`
	Relays           []vetResult `json:"relays"`
}

func parseListEntries(data []byte) []vetListEntry {
	var out []vetListEntry
	var cur *vetListEntry
	for line := range strings.Lines(string(data)) {
		trimmed := strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(trimmed, "## "); ok {
			out = append(out, vetListEntry{Name: strings.TrimSpace(name)})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "sdns://") {
			cur.RawStamps = append(cur.RawStamps, trimmed)
		} else {
			if cur.Description != "" {
				cur.Description += " "
			}
			cur.Description += trimmed
		}
	}
	return out
}

func readSignedListFile(dir, name string) ([]byte, []byte, error) {
	if dir != "" {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		sig, err := os.ReadFile(filepath.Join(dir, name+".minisig"))
		if err != nil {
			return nil, nil, err
		}
		return data, sig, nil
	}
	data, err := bootstrapFS.ReadFile("bootstrap/" + name)
	if err != nil {
		return nil, nil, err
	}
	sig, err := bootstrapFS.ReadFile("bootstrap/" + name + ".minisig")
	if err != nil {
		return nil, nil, err
	}
	return data, sig, nil
}

// inferOperatorJurisdiction maps a signed-list ODoH server or relay name to its
// operator and 2-letter jurisdiction code, preferring existing curated.json
// entries and dnscry.pt city mappings.
func inferOperatorJurisdiction(c curated, name, desc string) (operator, jurisdiction string) {
	for _, e := range c.Resolvers {
		if e.Name == name {
			return normOperator(e.Operator), normJurisdiction(e.Jurisdiction)
		}
	}
	for _, e := range c.Relays {
		if e.Name == name {
			return normOperator(e.Operator), normJurisdiction(e.Jurisdiction)
		}
	}
	if city, ok := strings.CutPrefix(name, "dnscry.pt-odoh-"); ok {
		// Look up the matching dnscry.pt DNSCrypt resolver or relay for its jurisdiction.
		for _, e := range c.Resolvers {
			if e.Name == "dnscry.pt-"+city+"-ipv4" {
				return "dnscry.pt", normJurisdiction(e.Jurisdiction)
			}
		}
		for _, e := range c.Relays {
			if e.Name == "dnscry.pt-anon-"+city+"-ipv4" {
				return "dnscry.pt", normJurisdiction(e.Jurisdiction)
			}
		}
		// Known cities not in DNSCrypt curated.json.
		switch city {
		case "hochiminhcity":
			return "dnscry.pt", "VN"
		case "islamabad":
			return "dnscry.pt", "PK"
		}
		return "dnscry.pt", ""
	}
	switch name {
	case "odoh-cloudflare":
		return "cloudflare", ""
	case "odoh-crypto-sx", "odohrelay-crypto-sx":
		return "frank-denis", ""
	case "odoh-snowstorm":
		return "snowstorm", ""
	case "odoh-id-gmail":
		return "tiarap", "SG"
	case "odoh-tiarap.org":
		return "tiarap", ""
	case "odohrelay-numa":
		return "numa", "DE"
	case "odohrelay-sh2o":
		return "sh2o", "ES"
	}
	_ = desc
	return "", ""
}

func vetResolver() *net.Resolver {
	srv := strings.TrimSpace(os.Getenv("BC_ODOH_DNS"))
	if srv == "system" {
		return net.DefaultResolver
	}
	if srv == "" {
		srv = "1.1.1.1:53"
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, srv)
		},
	}
}

func resolveHostAddrs(ctx context.Context, r *net.Resolver, st Stamp) (all, v4, v6 []netip.Addr, err error) {
	if st.Addr != "" {
		ap, err := netip.ParseAddrPort(st.Addr)
		if err != nil {
			return nil, nil, nil, err
		}
		a := ap.Addr().Unmap()
		if a.Is4() {
			return []netip.Addr{a}, []netip.Addr{a}, nil, nil
		}
		return []netip.Addr{a}, nil, []netip.Addr{a}, nil
	}
	host, _ := hostPort(st.Host)
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if a.Is4() {
			return []netip.Addr{a}, []netip.Addr{a}, nil, nil
		}
		return []netip.Addr{a}, nil, []netip.Addr{a}, nil
	}
	var err4, err6 error
	v4, err4 = r.LookupNetIP(ctx, "ip4", host)
	v6, err6 = r.LookupNetIP(ctx, "ip6", host)
	for i := range v4 {
		v4[i] = v4[i].Unmap()
	}
	for i := range v6 {
		v6[i] = v6[i].Unmap()
	}
	// Match admission.go's lookupAddresses ordering: A records first, then AAAA.
	all = append(all, v4...)
	all = append(all, v6...)
	if len(all) == 0 {
		return nil, nil, nil, fmt.Errorf("A: %v; AAAA: %v", err4, err6)
	}
	return all, v4, v6, nil
}

func isPublicUnicast(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !carrierGradeNAT.Contains(a)
}

func checkAddrsGlobalAndASN(addrs []netip.Addr) (asns []uint32, prefixes []string, ok bool, reasons []string) {
	if len(addrs) == 0 {
		return nil, nil, false, []string{"no addresses"}
	}
	ok = true
	asnSet := map[uint32]bool{}
	prefSet := map[string]bool{}
	for _, a := range addrs {
		if !isPublicUnicast(a) {
			ok = false
			reasons = append(reasons, fmt.Sprintf("non-global-unicast:%s", a))
			continue
		}
		asn, found := netasn.Lookup(a)
		if !found || asn == 0 {
			ok = false
			reasons = append(reasons, fmt.Sprintf("unknown-asn:%s", a))
		} else if !asnSet[asn] {
			asnSet[asn] = true
			asns = append(asns, asn)
		}
		p := networkPrefix(a).String()
		if !prefSet[p] {
			prefSet[p] = true
			prefixes = append(prefixes, p)
		}
	}
	slices.Sort(asns)
	slices.Sort(prefixes)
	return asns, prefixes, ok, reasons
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func formatSuite(c *odohConfig) string {
	kem, kdf, aead := c.suite.Params()
	kemName := fmt.Sprintf("0x%04x", uint16(kem))
	switch kem {
	case odohKEMX25519:
		kemName = "X25519"
	case odohKEMP256:
		kemName = "P-256"
	}
	kdfName := fmt.Sprintf("0x%04x", uint16(kdf))
	if kdf == odohKDF {
		kdfName = "HKDF-SHA256"
	}
	aeadName := fmt.Sprintf("0x%04x", uint16(aead))
	switch aead {
	case odohAES128:
		aeadName = "AES-128-GCM"
	case odohAES256:
		aeadName = "AES-256-GCM"
	case odohChaCha20:
		aeadName = "ChaCha20-Poly1305"
	}
	return fmt.Sprintf("%s/%s/%s", kemName, kdfName, aeadName)
}

func medianFloat64(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := slices.Clone(xs)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func newRelayClientForVet(d hostDialer, hop httpsHop) *relayClient {
	tr := hop.transport(d, nil)
	tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	ctx, cancel := context.WithCancel(context.Background())
	return &relayClient{hop: hop, transport: tr, ctx: ctx, cancel: cancel}
}

func vetDirectODoHQuery(ctx context.Context, rc *relayClient, cfg *odohConfig, name string) (*dns.Msg, time.Duration, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q.RecursionDesired = true
	q.AuthenticatedData = true
	q.SetEdns0(udpPayloadSize, true)
	prepared, err := prepare(q)
	if err != nil {
		return nil, 0, err
	}
	wire, err := prepared.Pack()
	if err != nil {
		return nil, 0, err
	}
	body, open, err := cfg.seal(wire)
	if err != nil {
		return nil, 0, err
	}
	began := time.Now()
	respBytes, err := rc.post(ctx, "", body)
	rtt := time.Since(began)
	if err != nil {
		return nil, rtt, err
	}
	plain, err := open(respBytes)
	if err != nil {
		return nil, rtt, err
	}
	ans, err := unpackReply(prepared, plain)
	if err != nil {
		return nil, rtt, err
	}
	if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) == 0 {
		return ans, rtt, fmt.Errorf("dns reply rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
	}
	return ans, rtt, nil
}

func vetRelayedODoHQuery(ctx context.Context, rc *relayClient, target Stamp, cfg *odohConfig, name string) (*dns.Msg, time.Duration, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q.RecursionDesired = true
	q.AuthenticatedData = true
	q.SetEdns0(udpPayloadSize, true)
	prepared, err := prepare(q)
	if err != nil {
		return nil, 0, err
	}
	began := time.Now()
	ans, err := exchangeODoH(ctx, rc, target, cfg, prepared)
	rtt := time.Since(began)
	if err != nil {
		return nil, rtt, err
	}
	if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) == 0 {
		return ans, rtt, fmt.Errorf("dns reply rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
	}
	return ans, rtt, nil
}

func shareNetwork(aASNs []uint32, aPrefs []string, bASNs []uint32, bPrefs []string) bool {
	for _, a := range aASNs {
		if slices.Contains(bASNs, a) {
			return true
		}
	}
	for _, p := range aPrefs {
		if slices.Contains(bPrefs, p) {
			return true
		}
	}
	return false
}

func TestVetODoH(t *testing.T) {
	listDir := os.Getenv("BC_ODOH_LIST_DIR")
	cur, err := loadCurated()
	if err != nil {
		t.Fatalf("load curated.json: %v", err)
	}

	// Verify both signed lists with the repo's own verifyList().
	relaysData, relaysSig, err := readSignedListFile(listDir, listODoHRelays)
	if err != nil {
		t.Fatalf("read %s: %v", listODoHRelays, err)
	}
	relaysList, err := verifyList(listPublicKey, listODoHRelays, relaysData, relaysSig)
	if err != nil {
		t.Fatalf("verify %s: %v", listODoHRelays, err)
	}

	serversData, serversSig, err := readSignedListFile(listDir, listODoHServers)
	if err != nil {
		t.Fatalf("read %s: %v", listODoHServers, err)
	}
	serversList, err := verifyList(listPublicKey, listODoHServers, serversData, serversSig)
	if err != nil {
		t.Fatalf("verify %s: %v", listODoHServers, err)
	}

	t.Logf("Verified %s (timestamp=%d, entries=%d) and %s (timestamp=%d, entries=%d)",
		listODoHRelays, relaysList.timestamp, len(relaysList.entries),
		listODoHServers, serversList.timestamp, len(serversList.entries))

	probeNames := []string{"example.com", "iana.org", "ietf.org", "wikipedia.org", "internetsociety.org"}
	if raw := strings.TrimSpace(os.Getenv("BC_ODOH_QUERIES")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n < len(probeNames) {
			probeNames = probeNames[:n]
		}
	}
	minPass := max(1, len(probeNames)-1)
	if len(probeNames) == 1 {
		minPass = 1
	}
	d := hostDialer{}
	resolver := vetResolver()
	var only map[string]bool
	if raw := strings.TrimSpace(os.Getenv("BC_ODOH_ONLY")); raw != "" {
		only = map[string]bool{}
		for _, n := range strings.Split(raw, ",") {
			if n = strings.TrimSpace(n); n != "" {
				only[n] = true
			}
		}
	}

	report := vetReport{
		ListSource:       listDir,
		RelaysTimestamp:  relaysList.timestamp,
		ServersTimestamp: serversList.timestamp,
		TimestampUTC:     time.Now().UTC().Format(time.RFC3339),
	}
	if report.ListSource == "" {
		report.ListSource = "embedded"
	}

	type vettedTarget struct {
		res   vetResult
		stamp Stamp
		cfg   *odohConfig
	}
	var passingTargets []vettedTarget

	// 1. Vet every ODoH target in odoh-servers.md.
	serverEntries := parseListEntries(serversData)
	for _, entry := range serverEntries {
		if only != nil && !only[entry.Name] {
			continue
		}
		op, juris := inferOperatorJurisdiction(cur, entry.Name, entry.Description)
		res := vetResult{
			Kind:         "target",
			Name:         entry.Name,
			Operator:     op,
			Jurisdiction: juris,
		}
		stamps := eligibleStamps(serversList.entries[entry.Name], StampODoHTarget)
		if len(stamps) == 0 {
			res.FailReasons = append(res.FailReasons, "stamp_invalid_or_v6_only")
			report.Targets = append(report.Targets, res)
			t.Logf("TARGET %-32s FAIL stamp", entry.Name)
			continue
		}
		st := stamps[0]
		res.Host = st.Host
		res.Path = st.Path
		res.Props = st.Props
		res.FlagsOK = (st.Props & stampPropsWanted) == stampPropsWanted
		if !res.FlagsOK {
			var missing []string
			if st.Props&stampPropDNSSEC == 0 {
				missing = append(missing, "dnssec")
			}
			if st.Props&stampPropNoLog == 0 {
				missing = append(missing, "nolog")
			}
			if st.Props&stampPropNoFilter == 0 {
				missing = append(missing, "nofilter")
			}
			res.FailReasons = append(res.FailReasons, "flags_missing:"+strings.Join(missing, "+"))
		}

		// Resolve A + AAAA.
		rctx, rcancel := context.WithTimeout(t.Context(), 5*time.Second)
		addrs, v4, v6, err := resolveHostAddrs(rctx, resolver, st)
		rcancel()
		if err != nil {
			res.FailReasons = append(res.FailReasons, "dns_resolve_failed")
			res.RawErrors = append(res.RawErrors, "resolve: "+err.Error())
			report.Targets = append(report.Targets, res)
			t.Logf("TARGET %-32s FAIL resolve (%v)", entry.Name, err)
			continue
		}
		res.ResolveOK = true
		for _, a := range addrs {
			res.Addrs = append(res.Addrs, a.String())
		}
		for _, a := range v4 {
			res.IPv4Addrs = append(res.IPv4Addrs, a.String())
		}
		for _, a := range v6 {
			res.IPv6Addrs = append(res.IPv6Addrs, a.String())
		}

		asns, prefixes, netOK, netReasons := checkAddrsGlobalAndASN(addrs)
		res.ASNs = asns
		res.Prefixes = prefixes
		res.GlobalASNOK = netOK
		if !netOK {
			res.FailReasons = append(res.FailReasons, netReasons...)
		}

		// TLS 1.3 + /.well-known/odohconfigs using repo's httpsHop.get and parseODoHConfigs.
		host, port := hostPort(st.Host)
		wkHop := httpsHop{host: host, port: port, addrs: addrs, path: odohWellKnown, hashes: st.Hashes}
		var tlsState tls.ConnectionState
		var tlsDone bool
		var tlsErr error
		tctx, tcancel := context.WithTimeout(t.Context(), odohFetchTimeout)
		traceCtx := httptrace.WithClientTrace(tctx, &httptrace.ClientTrace{
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				tlsDone = true
				tlsState = cs
				tlsErr = err
			},
		})
		rawCfg, err := wkHop.get(traceCtx, d, nil)
		tcancel()
		if tlsDone && tlsErr == nil && tlsState.Version == tls.VersionTLS13 {
			res.TLS13OK = true
			res.TLSVersion = tlsVersionName(tlsState.Version)
		} else if tlsDone && tlsErr != nil {
			res.FailReasons = append(res.FailReasons, "tls13_handshake_failed")
			res.RawErrors = append(res.RawErrors, "tls: "+tlsErr.Error())
		} else if err != nil {
			res.FailReasons = append(res.FailReasons, "tls_or_connect_failed")
			res.RawErrors = append(res.RawErrors, "odohconfigs_fetch: "+err.Error())
		}

		var cfg *odohConfig
		if err != nil {
			if res.TLS13OK {
				res.FailReasons = append(res.FailReasons, "odohconfigs_http_failed")
				res.RawErrors = append(res.RawErrors, "odohconfigs_http: "+err.Error())
			}
		} else {
			cfg, err = parseODoHConfigs(rawCfg)
			if err != nil {
				res.FailReasons = append(res.FailReasons, "odohconfigs_parse_failed")
				res.RawErrors = append(res.RawErrors, "parseODoHConfigs: "+err.Error())
			} else {
				res.ConfigOK = true
				res.Suite = formatSuite(cfg)
			}
		}

		// If target has valid TLS 1.3 + odohconfigs, run 5 direct ODoH queries
		// using the repo's seal/post/open/unpackReply to verify live ODoH
		// handling and measure median query latency (6 total requests/server).
		if res.TLS13OK && res.ConfigOK {
			targetHop := httpsHop{host: host, port: port, addrs: addrs, path: st.Path, hashes: st.Hashes}
			rc := newRelayClientForVet(d, targetHop)
			wctx, wcancel := context.WithTimeout(t.Context(), 5*time.Second)
			warmErr := rc.warm(wctx)
			wcancel()
			if warmErr != nil {
				res.DirectQueryErr = "warm: " + warmErr.Error()
				res.FailReasons = append(res.FailReasons, "direct_odoh_warm_failed")
				res.RawErrors = append(res.RawErrors, res.DirectQueryErr)
			} else {
				okCount := 0
				var lastErr error
				for _, qname := range probeNames {
					qctx, qcancel := context.WithTimeout(t.Context(), 5*time.Second)
					ans, rtt, qerr := vetDirectODoHQuery(qctx, rc, cfg, qname)
					qcancel()
					if qerr != nil {
						lastErr = qerr
						continue
					}
					okCount++
					res.LatenciesMS = append(res.LatenciesMS, float64(rtt.Microseconds())/1000.0)
					if qname == "internetsociety.org" && ans.AuthenticatedData {
						res.DNSSECAD = true
					}
				}
				if okCount >= minPass {
					res.DirectQueryOK = true
					res.MedianMS = medianFloat64(res.LatenciesMS)
				} else {
					if lastErr != nil {
						res.DirectQueryErr = lastErr.Error()
						res.RawErrors = append(res.RawErrors, fmt.Sprintf("direct_odoh (%d/5): %v", okCount, lastErr))
					}
					res.FailReasons = append(res.FailReasons, "direct_odoh_query_failed")
				}
			}
			rc.cancel()
			rc.close()
		}

		res.Passed = res.FlagsOK && res.ResolveOK && res.GlobalASNOK && res.TLS13OK && res.ConfigOK && res.DirectQueryOK
		report.Targets = append(report.Targets, res)
		if res.Passed {
			passingTargets = append(passingTargets, vettedTarget{res: res, stamp: st, cfg: cfg})
			t.Logf("TARGET %-32s PASS op=%-11s asn=%v prefix=%v suite=%s med=%.1fms ad=%v",
				entry.Name, res.Operator, res.ASNs, res.Prefixes, res.Suite, res.MedianMS, res.DNSSECAD)
		} else {
			t.Logf("TARGET %-32s FAIL reasons=%v errs=%v", entry.Name, res.FailReasons, res.RawErrors)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 2. Vet every ODoH relay in odoh-relays.md.
	relayEntries := parseListEntries(relaysData)
	for _, entry := range relayEntries {
		if only != nil && !only[entry.Name] {
			continue
		}
		op, juris := inferOperatorJurisdiction(cur, entry.Name, entry.Description)
		res := vetResult{
			Kind:         "relay",
			Name:         entry.Name,
			Operator:     op,
			Jurisdiction: juris,
		}
		stamps := eligibleStamps(relaysList.entries[entry.Name], StampODoHRelay)
		if len(stamps) == 0 {
			res.FailReasons = append(res.FailReasons, "stamp_invalid_or_v6_only")
			report.Relays = append(report.Relays, res)
			t.Logf("RELAY  %-32s FAIL stamp", entry.Name)
			continue
		}
		st := stamps[0]
		res.Host = st.Host
		res.Path = st.Path
		res.Props = st.Props
		res.FlagsOK = true // flag requirement is specified for targets

		rctx, rcancel := context.WithTimeout(t.Context(), 5*time.Second)
		addrs, v4, v6, err := resolveHostAddrs(rctx, resolver, st)
		rcancel()
		if err != nil {
			res.FailReasons = append(res.FailReasons, "dns_resolve_failed")
			res.RawErrors = append(res.RawErrors, "resolve: "+err.Error())
			report.Relays = append(report.Relays, res)
			t.Logf("RELAY  %-32s FAIL resolve (%v)", entry.Name, err)
			continue
		}
		res.ResolveOK = true
		for _, a := range addrs {
			res.Addrs = append(res.Addrs, a.String())
		}
		for _, a := range v4 {
			res.IPv4Addrs = append(res.IPv4Addrs, a.String())
		}
		for _, a := range v6 {
			res.IPv6Addrs = append(res.IPv6Addrs, a.String())
		}

		asns, prefixes, netOK, netReasons := checkAddrsGlobalAndASN(addrs)
		res.ASNs = asns
		res.Prefixes = prefixes
		res.GlobalASNOK = netOK
		if !netOK {
			res.FailReasons = append(res.FailReasons, netReasons...)
		}

		host, port := hostPort(st.Host)
		relayHop := httpsHop{host: host, port: port, addrs: addrs, path: st.Path, hashes: st.Hashes}
		rc := newRelayClientForVet(d, relayHop)

		var tlsState tls.ConnectionState
		var tlsDone bool
		var tlsErr error
		wctx, wcancel := context.WithTimeout(t.Context(), 5*time.Second)
		traceCtx := httptrace.WithClientTrace(wctx, &httptrace.ClientTrace{
			TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
				tlsDone = true
				tlsState = cs
				tlsErr = err
			},
		})
		warmErr := rc.warm(traceCtx)
		wcancel()
		if warmErr == nil && (!tlsDone || (tlsErr == nil && tlsState.Version == tls.VersionTLS13)) {
			res.TLS13OK = true
			if tlsDone {
				res.TLSVersion = tlsVersionName(tlsState.Version)
			} else {
				res.TLSVersion = "TLS1.3"
			}
		} else {
			res.FailReasons = append(res.FailReasons, "tls13_handshake_failed")
			if tlsErr != nil {
				res.RawErrors = append(res.RawErrors, "tls: "+tlsErr.Error())
			}
			if warmErr != nil {
				res.RawErrors = append(res.RawErrors, "warm: "+warmErr.Error())
			}
		}

		if res.TLS13OK {
			// Select at least 2 passing targets with a different operator (and
			// different ASN and /24), preferring distinct target operators so we
			// prove broad relay interop while staying <= 10 queries per relay.
			var chosen []vettedTarget
			seenTargetOps := map[string]bool{}
			// First pass: prefer targets from distinct operators (non-dnscry.pt first for variety, then fastest dnscry.pt).
			sortedTargets := slices.Clone(passingTargets)
			sort.Slice(sortedTargets, func(i, j int) bool {
				iBig := sortedTargets[i].res.Operator != "dnscry.pt"
				jBig := sortedTargets[j].res.Operator != "dnscry.pt"
				if iBig != jBig {
					return iBig
				}
				return sortedTargets[i].res.MedianMS < sortedTargets[j].res.MedianMS
			})
			for _, cand := range sortedTargets {
				if cand.res.Operator == res.Operator {
					continue
				}
				if shareNetwork(res.ASNs, res.Prefixes, cand.res.ASNs, cand.res.Prefixes) {
					continue
				}
				if seenTargetOps[cand.res.Operator] {
					continue
				}
				chosen = append(chosen, cand)
				seenTargetOps[cand.res.Operator] = true
				if len(chosen) == 2 {
					break
				}
			}
			// Fallback if fewer than 2 distinct target operators: allow same target operator (still != relay operator).
			if len(chosen) < 2 {
				for _, cand := range sortedTargets {
					if cand.res.Operator == res.Operator || shareNetwork(res.ASNs, res.Prefixes, cand.res.ASNs, cand.res.Prefixes) {
						continue
					}
					if slices.ContainsFunc(chosen, func(x vettedTarget) bool { return x.res.Name == cand.res.Name }) {
						continue
					}
					chosen = append(chosen, cand)
					if len(chosen) == 2 {
						break
					}
				}
			}

			if len(chosen) < 2 {
				res.FailReasons = append(res.FailReasons, "fewer_than_two_eligible_targets")
			} else {
				passedTargets := 0
				for _, tgt := range chosen {
					chk := vetRelayTargetCheck{
						Target:   tgt.res.Name,
						Operator: tgt.res.Operator,
						Attempts: len(probeNames),
					}
					var lastErr error
					for _, qname := range probeNames {
						qctx, qcancel := context.WithTimeout(t.Context(), 5*time.Second)
						ans, rtt, qerr := vetRelayedODoHQuery(qctx, rc, tgt.stamp, tgt.cfg, qname)
						qcancel()
						if qerr != nil {
							lastErr = qerr
							continue
						}
						chk.Successes++
						ms := float64(rtt.Microseconds()) / 1000.0
						chk.Latencies = append(chk.Latencies, ms)
						res.LatenciesMS = append(res.LatenciesMS, ms)
						if qname == "internetsociety.org" && ans.AuthenticatedData {
							chk.DNSSECSeen = true
						}
					}
					if chk.Successes >= minPass {
						chk.OK = true
						chk.MedianMS = medianFloat64(chk.Latencies)
						passedTargets++
					} else if lastErr != nil {
						chk.Error = lastErr.Error()
						res.RawErrors = append(res.RawErrors, fmt.Sprintf("relay->%s (%d/5): %v", tgt.res.Name, chk.Successes, lastErr))
					}
					res.RelayChecks = append(res.RelayChecks, chk)
				}
				if passedTargets < 2 {
					res.FailReasons = append(res.FailReasons, fmt.Sprintf("relay_targets_passed_%d_of_2", passedTargets))
				}
				res.MedianMS = medianFloat64(res.LatenciesMS)
			}
		}

		rc.cancel()
		rc.close()

		res.Passed = res.ResolveOK && res.GlobalASNOK && res.TLS13OK && len(res.FailReasons) == 0
		report.Relays = append(report.Relays, res)
		if res.Passed {
			t.Logf("RELAY  %-32s PASS op=%-11s asn=%v prefix=%v med=%.1fms checks=%+v",
				entry.Name, res.Operator, res.ASNs, res.Prefixes, res.MedianMS, res.RelayChecks)
		} else {
			t.Logf("RELAY  %-32s FAIL reasons=%v errs=%v checks=%+v",
				entry.Name, res.FailReasons, res.RawErrors, res.RelayChecks)
		}
		time.Sleep(100 * time.Millisecond)
	}

	if outPath := os.Getenv("BC_ODOH_VET_OUT"); outPath != "" {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatalf("marshal report: %v", err)
		}
		if err := os.WriteFile(outPath, b, 0o644); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
		t.Logf("Wrote JSON vetting report to %s", outPath)
	}

	// Ensure at least one relay and target succeeded.
	var relOK, tgtOK int
	for _, r := range report.Relays {
		if r.Passed {
			relOK++
		}
	}
	for _, tgt := range report.Targets {
		if tgt.Passed {
			tgtOK++
		}
	}
	t.Logf("Summary: relays %d/%d passed, targets %d/%d passed", relOK, len(report.Relays), tgtOK, len(report.Targets))
	if only == nil && (relOK == 0 || tgtOK == 0) {
		t.Errorf("vetting found unusable ODoH set: relays=%d targets=%d", relOK, tgtOK)
	}
}
