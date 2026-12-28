// Package authzone serves immutable, view-aware authoritative DNS data.
package authzone

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

const (
	defaultTTL  = 300
	maxFileSize = 4 << 20
	// MaxTTL bounds the TTL of zone records in seconds.
	MaxTTL = 7 * 24 * 60 * 60
)

// Options controls how zone files are loaded.
type Options struct {
	BaseDir string // File paths must stay inside it; defaults to the working directory
}

type rrsets map[uint16][]dns.RR
type records map[string]rrsets

type zone struct {
	name    string
	policy  model.ZonePolicy
	autoPTR bool
	nodes   records // nil RRsets mark empty non-terminals
	soa     *dns.SOA
}

// Engine is an immutable snapshot of authoritative DNS data.
type Engine struct {
	global    map[string]*zone
	views     map[string]map[string]*zone // restricted zones and overrides
	reverse   reverseIndex
	byViewPTR map[string]reverseIndex
}

var _ model.ZoneViewEngine = (*Engine)(nil)

// Build loads and validates zone data for each effective view.
func Build(configs []model.ZoneConfig, options Options) (*Engine, error) {
	e := newEngine()
	scopes := make(map[string]map[string]bool)
	for _, config := range configs {
		if _, ok := dns.IsDomainName(config.Name); !ok {
			return nil, fmt.Errorf("invalid zone name %q", config.Name)
		}
		name := dns.CanonicalName(config.Name)
		switch config.Policy {
		case "":
			config.Policy = model.ZoneAuthoritative
		case model.ZoneAuthoritative, model.ZoneFallthrough, model.ZoneNXDomain:
		default:
			return nil, fmt.Errorf("zone %q: invalid policy %q", name, config.Policy)
		}
		if err := checkScope(scopes, name, config.Views); err != nil {
			return nil, err
		}
		base, overrides, err := loadRecords(name, config, options)
		if err != nil {
			return nil, fmt.Errorf("zone %q: %w", name, err)
		}
		var shared *zone
		add := func(view string, index map[string]*zone) error {
			data := base
			if overlay := overrides[view]; len(overlay) != 0 {
				data = maps.Clone(base)
				merge(data, overlay)
			} else if shared != nil {
				index[name] = shared
				return nil
			}
			z, err := compileZone(name, config, data)
			if err != nil {
				return fmt.Errorf("zone %q, view %q: %w", name, view, err)
			}
			if len(overrides[view]) == 0 {
				shared = z
			}
			index[name] = z
			return nil
		}
		visible := config.Views
		if len(visible) == 0 {
			if err := add("", e.global); err != nil {
				return nil, err
			}
			visible = slices.Sorted(maps.Keys(overrides))
		}
		for _, view := range visible {
			if e.views[view] == nil {
				e.views[view] = make(map[string]*zone)
			}
			if err := add(view, e.views[view]); err != nil {
				return nil, err
			}
		}
	}
	e.indexReverse()
	return e, nil
}

func newEngine() *Engine {
	return &Engine{global: make(map[string]*zone), views: make(map[string]map[string]*zone)}
}

func (e *Engine) indexReverse() {
	needsPTR := func(zones map[string]*zone) bool {
		for _, z := range zones {
			if z.autoPTR && z.policy != model.ZoneNXDomain {
				return true
			}
		}
		return false
	}
	hasAutoPTR := needsPTR(e.global)
	for _, zones := range e.views {
		if hasAutoPTR || needsPTR(zones) {
			hasAutoPTR = true
			break
		}
	}
	if !hasAutoPTR {
		return
	}
	e.reverse = e.buildReverse("")
	e.byViewPTR = make(map[string]reverseIndex, len(e.views))
	for view := range e.views {
		e.byViewPTR[view] = e.buildReverse(view)
	}
}

func checkScope(scopes map[string]map[string]bool, name string, views []string) error {
	seen := scopes[name]
	if seen == nil {
		seen = make(map[string]bool)
		scopes[name] = seen
	}
	if len(views) == 0 {
		if len(seen) != 0 {
			return fmt.Errorf("zone %q: overlapping views", name)
		}
		seen[""] = true
	}
	for _, view := range views {
		if view == "" || seen[""] || seen[view] {
			return fmt.Errorf("zone %q: empty or overlapping view %q", name, view)
		}
		seen[view] = true
	}
	return nil
}

func loadRecords(name string, config model.ZoneConfig, options Options) (records, map[string]records, error) {
	base := make(records)
	if config.File != "" {
		if err := loadFile(base, name, config.File, options); err != nil {
			return nil, nil, fmt.Errorf("file %q: %w", config.File, err)
		}
	}
	if err := parseText(base, name, strings.NewReader(config.Raw), "raw"); err != nil {
		return nil, nil, err
	}

	structured := make(records)
	overrides := make(map[string]records)
	for i, record := range config.Records {
		rr, err := parseRecord(name, record)
		if err != nil {
			return nil, nil, fmt.Errorf("record %d: %w", i, err)
		}
		if len(record.Views) == 0 {
			addRR(structured, rr)
		}
		for _, view := range record.Views {
			if view == "" {
				return nil, nil, fmt.Errorf("record %d: empty view name", i)
			}
			if overrides[view] == nil {
				overrides[view] = make(records)
			}
			addRR(overrides[view], rr)
		}
	}
	merge(base, structured)
	return base, overrides, nil
}

func loadFile(data records, zoneName, path string, options Options) error {
	base := options.BaseDir
	if base == "" {
		base = "."
	}
	raw, err := ReadZoneFile(base, path)
	if err != nil {
		return err
	}
	return parseText(data, zoneName, bytes.NewReader(raw), path)
}

// ZoneFilePath checks the file path lexically. With no base, absolute paths
// can only be checked for form; confinement is checked when a base is known.
func ZoneFilePath(base, path string) (string, error) {
	if strings.ContainsRune(path, 0) {
		return "", errors.New("invalid zone file path")
	}
	if filepath.IsAbs(path) {
		if base == "" {
			return path, nil
		}
		abs, err := filepath.Abs(base)
		if err != nil {
			return "", err
		}
		path, err = filepath.Rel(abs, path)
		if err != nil {
			return "", err
		}
	}
	if !filepath.IsLocal(path) {
		return "", errors.New("zone file must be inside the zone directory")
	}
	return path, nil
}

// ReadZoneFile reads at most 4 MiB from a regular file within base.
func ReadZoneFile(base, path string) ([]byte, error) {
	local, err := ZoneFilePath(base, path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.OpenFile(local, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, fmt.Errorf("expected a regular zone file of at most %d bytes", maxFileSize)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if len(raw) > maxFileSize {
		return nil, fmt.Errorf("zone file exceeds %d bytes", maxFileSize)
	}
	return raw, err
}

func parser(source io.Reader, origin, file string) *dns.ZoneParser {
	p := dns.NewZoneParser(source, origin, file)
	p.SetDefaultTTL(defaultTTL)
	p.SetIncludeAllowed(false)
	return p
}

func parseText(dst records, origin string, source io.Reader, file string) error {
	p := parser(source, origin, file)
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		if err := validateRR(origin, rr); err != nil {
			return err
		}
		addRR(dst, rr)
	}
	return p.Err()
}

func parseRecord(origin string, record model.RecordConfig) (dns.RR, error) {
	owner := record.Name
	if owner == "@" {
		owner = origin
	}
	if _, ok := dns.IsDomainName(owner); !ok {
		return nil, fmt.Errorf("invalid owner %q", owner)
	}
	if !dns.IsFqdn(owner) {
		owner = dns.Fqdn(owner)
		if origin != "." {
			owner += origin
		}
	}
	typ := strings.ToUpper(record.Type)
	rrtype, ok := dns.StringToType[typ]
	if !ok {
		return nil, fmt.Errorf("unknown type %q", record.Type)
	}
	ttl := record.TTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	p := parser(strings.NewReader(fmt.Sprintf("%s %d IN %s %s", owner, ttl, typ, record.Value)), origin, "")
	rr, ok := p.Next()
	if _, extra := p.Next(); !ok || extra || p.Err() != nil {
		return nil, fmt.Errorf("expected one %s record: %v", typ, p.Err())
	}
	if rr.Header().Rrtype != rrtype || rr.Header().Name != owner {
		return nil, fmt.Errorf("expected %s record at %q", typ, owner)
	}
	return rr, validateRR(origin, rr)
}

func validateRR(origin string, rr dns.RR) error {
	h := rr.Header()
	if h.Ttl > MaxTTL {
		return fmt.Errorf("record TTL must not exceed %d seconds", MaxTTL)
	}
	if !dns.IsSubDomain(origin, h.Name) || h.Class != dns.ClassINET {
		return fmt.Errorf("owner %q must be in zone %q and class IN", h.Name, origin)
	}
	switch h.Rrtype {
	case dns.TypeNone, dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY, dns.TypeAXFR, dns.TypeIXFR, dns.TypeANY:
		return fmt.Errorf("invalid zone record type %d", h.Rrtype)
	case dns.TypeSOA:
		if dns.CanonicalName(h.Name) != origin {
			return fmt.Errorf("SOA owner %q must be the zone apex", h.Name)
		}
	}
	switch rr := rr.(type) {
	case *dns.A:
		if rr.A.To4() == nil {
			return fmt.Errorf("invalid A address at %q", h.Name)
		}
	case *dns.AAAA:
		if rr.AAAA.To16() == nil {
			return fmt.Errorf("invalid AAAA address at %q", h.Name)
		}
	case *dns.CNAME:
		if rr.Target == "" {
			return fmt.Errorf("missing CNAME target at %q", h.Name)
		}
		rr.Target = dns.CanonicalName(rr.Target)
	}
	if _, err := dns.PackRR(rr, make([]byte, dns.Len(rr)), 0, nil, false); err != nil {
		return fmt.Errorf("invalid record at %q: %w", h.Name, err)
	}
	if h.Rdlength == 0 {
		return fmt.Errorf("missing record data at %q", h.Name)
	}
	h.Name = dns.CanonicalName(h.Name)
	return nil
}

func addRR(dst records, rr dns.RR) {
	h := rr.Header()
	if dst[h.Name] == nil {
		dst[h.Name] = make(rrsets)
	}
	dst[h.Name][h.Rrtype] = append(dst[h.Name][h.Rrtype], rr)
}

// merge replaces complete RRsets and leaves its inputs' RRsets immutable.
func merge(dst, src records) {
	for name, sets := range src {
		merged := maps.Clone(dst[name])
		if merged == nil {
			merged = make(rrsets)
		}
		maps.Copy(merged, sets)
		dst[name] = merged
	}
}

func compileZone(name string, config model.ZoneConfig, data records) (*zone, error) {
	z := &zone{name: name, policy: config.Policy, autoPTR: config.AutoPTR, nodes: make(records)}
	for owner, sets := range data {
		node := make(rrsets, len(sets))
		for typ, set := range sets {
			node[typ] = normalizeSet(set)
		}
		if aliases := node[dns.TypeCNAME]; len(aliases) != 0 {
			if len(aliases) != 1 || len(node) != 1 || owner == name {
				return nil, fmt.Errorf("CNAME at %q must be a single record with no other types and cannot be at the apex", owner)
			}
		}
		z.nodes[owner] = node
		for ancestor := owner; ancestor != name; {
			ancestor = parent(ancestor)
			if _, exists := z.nodes[ancestor]; exists {
				break
			}
			z.nodes[ancestor] = nil
		}
	}
	apex := z.nodes[name]
	if apex == nil {
		apex = make(rrsets)
		z.nodes[name] = apex
	}
	if len(apex[dns.TypeSOA]) > 1 {
		return nil, fmt.Errorf("multiple SOA records at %q", name)
	}
	if len(apex[dns.TypeSOA]) == 1 {
		z.soa = apex[dns.TypeSOA][0].(*dns.SOA)
	}
	ns := child("ns", name)
	if z.soa != nil {
		ns = z.soa.Ns
	}
	if set := apex[dns.TypeNS]; len(set) > 0 {
		ns = set[0].(*dns.NS).Ns
	} else {
		apex[dns.TypeNS] = []dns.RR{&dns.NS{Hdr: header(name, dns.TypeNS, defaultTTL), Ns: ns}}
	}
	if z.soa == nil || z.policy == model.ZoneNXDomain {
		z.soa = makeSOA(name, ns, serial(z.nodes))
		apex[dns.TypeSOA] = []dns.RR{z.soa}
	}
	return z, nil
}

func normalizeSet(set []dns.RR) []dns.RR {
	ttl := set[0].Header().Ttl
	for _, rr := range set[1:] {
		ttl = min(ttl, rr.Header().Ttl)
	}
	unique := make(map[string]dns.RR, len(set))
	for _, rr := range set {
		if rr.Header().Ttl != ttl {
			rr = dns.Copy(rr)
			rr.Header().Ttl = ttl
		}
		unique[rr.String()] = rr
	}
	out := make([]dns.RR, 0, len(unique))
	for _, key := range slices.Sorted(maps.Keys(unique)) {
		out = append(out, unique[key])
	}
	return out
}

func serial(data records) uint32 {
	var lines []string
	for _, sets := range data {
		for _, set := range sets {
			for _, rr := range set {
				lines = append(lines, rr.String())
			}
		}
	}
	slices.Sort(lines)
	hash := fnv.New32a()
	for _, line := range lines {
		io.WriteString(hash, line)
		io.WriteString(hash, "\n")
	}
	return hash.Sum32()
}

func makeSOA(name, ns string, serial uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: header(name, dns.TypeSOA, defaultTTL), Ns: ns, Mbox: child("hostmaster", name),
		Serial: serial, Refresh: 3600, Retry: 900, Expire: 1209600, Minttl: defaultTTL,
	}
}

func header(name string, typ uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: ttl}
}
