package filter

import (
	"fmt"
	"hash/maphash"
	"net"
	"net/netip"
	"slices"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const (
	maxRegex         = 32
	maxFallbackRules = 1_000
	maxCompiledRules = 5_000_000
)

type source struct {
	name, body string
	views      []string
	custom     bool
	protection string // Protection ID, or empty
}

type entry struct {
	key, text, source, extra, next uint32
	keyLen, textLen                uint16
	flags                          ruleFlags
}

type snapshot struct {
	config   model.BlockingConfig
	sources  []source
	entries  []entry
	extras   []conditions
	keys     string
	seed     maphash.Seed
	slots    []uint32 // one-based heads of equal-suffix chains
	fallback []uint32 // regexes and wildcards without a fixed right-hand suffix
	checks   checks
}

type viewExclusions struct {
	all   bool
	views []string
}

type compiler struct {
	snapshot
	keys          strings.Builder
	disabled      [3]map[string]viewExclusions // see cancelTier
	over          bool                         // the current source exceeds ruleLimit
	regexCount    int
	fallbackCount int
	ruleLimit     int
	err           error
}

// ValidateRules reports whether custom rules alone fit the compiler's limits.
// List rules never count against them, because custom rules compile first.
func ValidateRules(rules []model.RuleConfig) error {
	_, err := compile(model.BlockingConfig{}, rules, nil, maxCompiledRules)
	return err
}

// compile builds a snapshot in which a list that exceeds the rule budget
// contributes nothing. Its $badfilter directives have already acted on other
// lists by the time it overflows, so such a list is excluded and all recompiled.
func compile(config model.BlockingConfig, customs []model.RuleConfig, lists []listState, ruleLimit int) (*snapshot, error) {
	excluded := make([]bool, len(lists))
	for {
		s, retry, err := compileWithout(config, customs, lists, ruleLimit, excluded)
		if retry < 0 {
			return s, err
		}
		excluded[retry] = true
	}
}

// compileWithout returns the index of a list to exclude and retry without, or -1.
func compileWithout(config model.BlockingConfig, customs []model.RuleConfig, lists []listState, ruleLimit int,
	excluded []bool) (*snapshot, int, error) {
	c := compiler{snapshot: snapshot{config: config, seed: maphash.MakeSeed()}, ruleLimit: ruleLimit}
	for _, r := range customs {
		c.sources = append(c.sources, source{name: "custom", body: r.Rule, views: r.Views, custom: true})
	}
	for i, l := range lists {
		if excluded[i] {
			l.body = ""
		}
		c.sources = append(c.sources, source{name: l.config.Name, body: l.body, views: l.config.Views, protection: l.protection})
	}

	formatFor := func(i int) (format string, trusted, allowList bool) {
		if i < len(customs) {
			return "adblock", true, false
		}
		l := lists[i-len(customs)]
		return l.config.Format, l.location.Scheme == "file", l.config.Allow
	}

	// Collect cancellations first. Custom directives can also cancel list rules.
	directives := 0
	directed := make([]bool, len(c.sources))
	for i, s := range c.sources {
		format, trusted, _ := formatFor(i)
		tier := c.disabled[cancelTier(s)]
		for line := range strings.Lines(s.body) {
			if !strings.Contains(line, "badfilter") {
				continue
			}
			walkLine(line, format, trusted, true, func(r ruleSpec) bool {
				if r.flags&badfilter != 0 {
					directives++
					directed[i] = true
					if directives > ruleLimit {
						return false
					}
					if tier == nil {
						tier = make(map[string]viewExclusions)
						c.disabled[cancelTier(s)] = tier
					}
					id := r.identity()
					ex := tier[id]
					ex.all = ex.all || len(s.views) == 0
					ex.views = append(ex.views, s.views...)
					tier[id] = ex
				}
				return true
			})
			if directives > ruleLimit {
				return nil, -1, fmt.Errorf("filter exceeds %d cancellation directives", ruleLimit)
			}
		}
	}

	for i, s := range c.sources {
		if i >= len(customs) && excluded[i-len(customs)] {
			l := &lists[i-len(customs)]
			l.over, l.status.Rules = true, 0
			continue
		}
		format, trusted, allowList := formatFor(i)
		cancellations, customCancellations := c.disabled[cancelTier(s)], c.disabled[1]
		checkCancellations := len(cancellations)+len(customCancellations) != 0
		var offset, rules, skipped int
		entries, extras, regexes, fallbacks := len(c.entries), len(c.extras), c.regexCount, c.fallbackCount
		c.over = false
		for line := range strings.Lines(s.body) {
			raw := strings.TrimSpace(line)
			start := offset + strings.Index(line, raw)
			var canceled int
			n, k := walkLine(line, format, trusted, checkCancellations, func(r ruleSpec) bool {
				if r.flags&badfilter != 0 {
					return true
				}
				if checkCancellations {
					id := r.identity()
					ex := cancellations[id]
					if !s.custom {
						custom := customCancellations[id]
						ex.all = ex.all || custom.all
						if len(custom.views) != 0 {
							ex.views = slices.Concat(ex.views, custom.views)
						}
					}
					if ex.all || (len(s.views) > 0 && allExcluded(s.views, ex.views)) {
						canceled++
						return true
					}
					r.extra.excludedViews = ex.views
				}
				// A Protection only blocks, and never outranks an exception.
				if s.protection != "" {
					r.flags &^= important
					r.extra.rewrite = rewrite{}
				}
				if allowList {
					r.flags |= allow
				}
				return c.add(r, uint32(i), raw, start)
			})
			if c.err != nil {
				return nil, -1, c.err
			}
			rules += n - canceled
			skipped += k
			offset += len(line)
		}
		if s.custom {
			if c.over {
				return nil, -1, fmt.Errorf("filter exceeds %d compiled rules", c.ruleLimit)
			}
			continue
		}
		// A list that does not fit is left out whole; earlier ones stay.
		if c.over && directed[i] {
			lists[i-len(customs)].status.Skipped = skipped
			return nil, i - len(customs), nil
		}
		if c.over {
			c.entries, c.extras = c.entries[:entries], c.extras[:extras]
			c.regexCount, c.fallbackCount = regexes, fallbacks
			rules = 0
		}
		l := &lists[i-len(customs)]
		l.over, l.status.Rules, l.status.Skipped = c.over, rules, skipped
	}

	c.snapshot.keys = c.keys.String()
	c.buildSlots()
	s := c.snapshot
	return &s, -1, nil
}

// cancelTier keeps $badfilter in a Blocklist from removing Protection rules.
// Custom directives apply to both.
func cancelTier(s source) int {
	if s.protection != "" {
		return 2
	}
	return tierFor(s)
}

func tierFor(s source) int {
	if s.custom {
		return 1
	}
	return 0
}

func allExcluded(views, excluded []string) bool {
	for _, v := range views {
		if !slices.Contains(excluded, v) {
			return false
		}
	}
	return true
}

func (c *compiler) add(r ruleSpec, source uint32, raw string, start int) bool {
	key := r.pattern
	if r.extra.regex != nil {
		if c.regexCount >= maxRegex {
			return false
		}
		key = ""
	} else if star := strings.LastIndexByte(key, '*'); star >= 0 {
		r.extra.pattern = key
		key = key[star:]
		_, key, _ = strings.Cut(key, ".")
	}

	if key == "" && c.fallbackCount >= maxFallbackRules {
		if c.sources[source].custom {
			c.err = fmt.Errorf("custom filter exceeds %d rules without a fixed suffix", maxFallbackRules)
		}
		return false
	}
	if len(c.entries) >= c.ruleLimit {
		c.over = true
		return false
	}
	if key == "" {
		c.fallbackCount++
	}
	if r.extra.regex != nil {
		c.regexCount++
	}

	e := entry{source: source, text: uint32(start), textLen: uint16(len(raw)), keyLen: uint16(len(key)), flags: r.flags}
	if i := strings.Index(raw, key); i >= 0 {
		e.key = uint32(start + i)
	} else {
		e.flags |= normalizedKey
		e.key = uint32(c.keys.Len())
		c.keys.WriteString(key)
	}
	if x := r.extra; len(x.clients)+len(x.excludedClients)+len(x.types)+len(x.excludedTypes)+
		len(x.denyallow)+len(x.excludedViews) != 0 || x.rewrite.active || x.pattern != "" || x.regex != nil {
		c.extras = append(c.extras, x)
		e.extra = uint32(len(c.extras))
	}
	c.entries = append(c.entries, e)
	return true
}

func (s *snapshot) key(e *entry) string {
	if e.flags&normalizedKey != 0 {
		return s.keys[e.key : e.key+uint32(e.keyLen)]
	}
	return s.sources[e.source].body[e.key : e.key+uint32(e.keyLen)]
}

func (s *snapshot) buildSlots() {
	n := 1
	for n-n/4 <= len(s.entries) {
		n *= 2
	}
	s.slots = make([]uint32, n)
	for i := len(s.entries) - 1; i >= 0; i-- {
		e := &s.entries[i]
		key := s.key(e)
		if key == "" {
			s.fallback = append(s.fallback, uint32(i+1))
			continue
		}
		slot := s.slot(key)
		e.next, s.slots[slot] = s.slots[slot], uint32(i+1)
	}
	slices.Reverse(s.fallback)
}

func (s *snapshot) slot(key string) uint64 {
	mask := uint64(len(s.slots) - 1)
	i := maphash.String(s.seed, key) & mask
	for index := s.slots[i]; index != 0 && s.key(&s.entries[index-1]) != key; index = s.slots[i] {
		i = (i + 1) & mask
	}
	return i
}

func (s *snapshot) match(q model.FilterRequest, name string, paused bool) (*entry, *conditions, []dns.RR) {
	var best uint32
	var detail *conditions
	var records []dns.RR
	var rank int
	consider := func(id uint32, suffix string) {
		e := &s.entries[id-1]
		src := &s.sources[e.source]
		priority := 1 + 4*tierFor(*src)
		if e.flags&allow != 0 {
			priority++
		}
		if e.flags&important != 0 {
			priority += 2
		}
		if priority < rank {
			return
		}
		tied := priority == rank && id >= best
		if tied && (detail == nil || detail.rewrite.rr == nil || e.extra == 0 || s.extras[e.extra-1].rewrite.rr == nil) {
			return
		}
		if len(src.views) != 0 && !slices.Contains(src.views, q.View) {
			return
		}
		var x *conditions
		if e.extra != 0 {
			x = &s.extras[e.extra-1]
			if slices.Contains(x.excludedViews, q.View) || !x.matches(q, name) {
				return
			}
		}
		if paused && e.flags&allow == 0 && !(src.custom && x != nil && x.rewrite.active) {
			return
		}
		if x != nil && x.pattern != "" {
			if !wildcardMatch(x.pattern, name, e.flags&exact != 0) {
				return
			}
		} else if x == nil || x.regex == nil {
			if e.flags&exact != 0 && suffix != name {
				return
			}
		} else if !x.regex.MatchString(name) {
			return
		}
		if tied {
			first := &s.entries[best-1]
			if s.key(first) == s.key(e) && first.flags&exact == e.flags&exact &&
				detail.pattern == x.pattern && sameRegex(detail, x) {
				records = append(records, x.rewrite.rr)
			}
			return
		}
		best, detail, rank = id, x, priority
		records = nil
	}
	for suffix := name; suffix != ""; {
		for i := s.slots[s.slot(suffix)]; i != 0; i = s.entries[i-1].next {
			consider(i, suffix)
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	for _, id := range s.fallback {
		consider(id, "")
	}
	if best == 0 {
		return nil, nil, nil
	}
	return &s.entries[best-1], detail, records
}

func sameRegex(a, b *conditions) bool {
	if a.regex == nil || b.regex == nil {
		return a.regex == b.regex
	}
	return a.regex.String() == b.regex.String()
}

func (x *conditions) matches(q model.FilterRequest, name string) bool {
	if len(x.types) != 0 && !slices.Contains(x.types, q.Qtype) || slices.Contains(x.excludedTypes, q.Qtype) {
		return false
	}
	if len(x.clients) != 0 && !containsIP(x.clients, q.Client) || containsIP(x.excludedClients, q.Client) {
		return false
	}
	for _, domain := range x.denyallow {
		if name == domain || (strings.HasSuffix(name, domain) && name[len(name)-len(domain)-1] == '.') {
			return false
		}
	}
	return true
}

func containsIP(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Match labels from the right. A leading "*." requires at least one label
// and covers deeper subdomains, while mid-label stars stay within a label.
func wildcardMatch(pattern, name string, exact bool) bool {
	for {
		p, n := strings.LastIndexByte(pattern, '.'), strings.LastIndexByte(name, '.')
		label := pattern[p+1:]
		if p < 0 && label == "*" {
			return name != ""
		}
		if !globLabel(label, name[n+1:]) {
			return false
		}
		if p < 0 {
			return !exact || n < 0
		}
		if n < 0 {
			return false
		}
		pattern, name = pattern[:p], name[:n]
	}
}

func globLabel(pattern, label string) bool {
	p, n, star, matched := 0, 0, -1, 0
	for n < len(label) {
		switch {
		case p < len(pattern) && pattern[p] == label[n]:
			p++
			n++
		case p < len(pattern) && pattern[p] == '*':
			star, matched = p, n
			p++
		case star >= 0:
			matched++
			p, n = star+1, matched
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

func (s *snapshot) verdict(e *entry, x *conditions, records []dns.RR, q model.FilterRequest) model.FilterVerdict {
	src := &s.sources[e.source]
	v := model.FilterVerdict{Action: model.FilterBlock, List: src.name, Rule: strings.Clone(src.body[e.text : e.text+uint32(e.textLen)])}
	if e.flags&allow != 0 {
		v.Action = model.FilterAllow
		return v
	}
	v.Protection = src.protection
	ttl := s.ttl()
	if x != nil && x.rewrite.active {
		w := x.rewrite
		v.Action, v.Rcode, v.RewriteCNAME = model.FilterRewrite, w.rcode, w.cname
		if w.rr != nil {
			for _, rr := range append([]dns.RR{w.rr}, records...) {
				if q.Qtype == rr.Header().Rrtype || q.Qtype == dns.TypeANY {
					rr = dns.Copy(rr)
					h := rr.Header()
					h.Name, h.Class, h.Ttl = dns.Fqdn(q.Name), dns.ClassINET, ttl
					v.Answer = append(v.Answer, rr)
				}
			}
		}
		return v
	}
	s.blockedAnswer(&v, q)
	return v
}

func (s *snapshot) ttl() uint32 {
	if s.config.TTL == 0 {
		return 60
	}
	return s.config.TTL
}

// blockedAnswer fills in the configured response to a blocked lookup.
func (s *snapshot) blockedAnswer(v *model.FilterVerdict, q model.FilterRequest) {
	ttl := s.ttl()
	switch s.config.Mode {
	case "nxdomain":
		v.Rcode = dns.RcodeNameError
	case "refused":
		v.Rcode = dns.RcodeRefused
	default:
		h := dns.RR_Header{Name: dns.Fqdn(q.Name), Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: ttl}
		switch q.Qtype {
		case dns.TypeA:
			v.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IP{0, 0, 0, 0}}}
		case dns.TypeAAAA:
			v.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: make(net.IP, 16)}}
		}
	}
}
