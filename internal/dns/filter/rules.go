package filter

import (
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

const maxRuleLen = 4096

type ruleFlags uint8

const (
	exact ruleFlags = 1 << iota
	allow
	important
	badfilter
	normalizedKey
)

type ruleSpec struct {
	pattern string
	flags   ruleFlags
	extra   conditions
	mods    []string // populated only when badfilter identities are needed
}

type conditions struct {
	clients, excludedClients []netip.Prefix
	types, excludedTypes     []uint16
	denyallow, excludedViews []string
	rewrite                  rewrite
	pattern                  string
	regex                    *regexp.Regexp
}

type rewrite struct {
	active bool
	rcode  int
	rr     dns.RR
	cname  string
}

func lowerDomain(s string) string {
	for i := range len(s) {
		if s[i] >= 128 {
			ascii, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return ""
			}
			return strings.TrimSuffix(strings.ToLower(ascii), ".")
		}
	}
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func domainPattern(s string) string {
	if strings.HasSuffix(s, "..") {
		return ""
	}
	if strings.Contains(s, "*") {
		var nonASCII bool
		for i := range len(s) {
			nonASCII = nonASCII || s[i] >= 128
		}
		if nonASCII {
			labels := strings.Split(s, ".")
			for i, label := range labels {
				if !strings.Contains(label, "*") {
					labels[i] = lowerDomain(label)
				}
			}
			s = strings.Join(labels, ".")
		}
	}
	s = lowerDomain(s)
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	literalLabel := false
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '*') {
				return ""
			}
		}
		literalLabel = literalLabel || (strings.Trim(label, "-_") != "" && !strings.Contains(label, "*"))
	}
	if strings.Contains(s, "*") && (!strings.Contains(s, ".") || !literalLabel) {
		return ""
	}
	return s
}

// walkLine reports accepted entries and counts unsupported lines once per line.
func walkLine(line, format string, trusted, identity bool, accept func(ruleSpec) bool) (rules, skipped int) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[Adblock") {
		return 0, 0
	}
	for _, marker := range [...]string{"##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#%#", "#@%#"} {
		if strings.Contains(line, marker) {
			return 0, 1
		}
	}
	if strings.HasPrefix(line, "#") {
		return 0, 0
	}
	if len(line) > maxRuleLen {
		return 0, 1
	}
	if format == "hosts" || format == "" || format == "auto" {
		first, _, _ := strings.Cut(line, "#")
		fields := strings.FieldsSeq(first)
		var ip netip.Addr
		var gotAddress bool
		for field := range fields {
			if !gotAddress {
				var err error
				ip, err = netip.ParseAddr(field)
				if err != nil || ip.Zone() != "" {
					break
				}
				ip = ip.Unmap()
				gotAddress = true
				continue
			}
			domain := domainPattern(field)
			switch domain {
			case "localhost", "localhost.localdomain", "localdomain", "broadcasthost",
				"ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
				"ip6-allnodes", "ip6-allrouters", "ip6-allhosts":
				continue
			}
			if strings.HasSuffix(domain, ".localhost") {
				continue
			}
			if domain == "" || strings.Contains(domain, "*") {
				skipped = 1
				continue
			}
			r := ruleSpec{pattern: domain, flags: exact}
			if trusted && !ip.IsUnspecified() && !ip.IsLoopback() {
				r.extra.rewrite = ipRewrite(ip)
			}
			if accept(r) {
				rules++
			} else {
				skipped = 1
			}
		}
		if gotAddress {
			return rules, skipped
		}
		if format == "hosts" {
			return 0, 1
		}
	}
	if format == "domains" {
		line, _, _ = strings.Cut(line, "#")
		domain := domainPattern(strings.TrimSpace(line))
		if domain != "" && accept(ruleSpec{pattern: domain, flags: exact}) {
			return 1, 0
		}
		return 0, 1
	}
	r, ok := parseAdblock(line, trusted, identity)
	if !ok || !accept(r) {
		return 0, 1
	}
	if r.flags&badfilter != 0 {
		return 0, 0
	}
	return 1, 0
}

func parseAdblock(line string, trusted, identity bool) (r ruleSpec, ok bool) {
	r.flags = exact
	if rest, yes := strings.CutPrefix(line, "@@"); yes {
		r.flags |= allow
		line = rest
	}
	var opts string
	if strings.HasPrefix(line, "/") {
		end := 1
		for ; end < len(line); end++ {
			if line[end] == '\\' {
				end++
			} else if line[end] == '/' {
				break
			}
		}
		if end >= len(line) || (end+1 < len(line) && line[end+1] != '$') {
			return r, false
		}
		r.pattern = line[:end+1]
		expr := line[1:end]
		if strings.Contains(expr, `\/`) {
			return r, false
		}
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil || !requiresLiteral(tree) {
			return r, false
		}
		r.extra.regex, err = regexp.Compile("(?i)" + expr)
		if err != nil {
			return r, false
		}
		opts = line[end+1:]
	} else {
		var hasOpts bool
		line, opts, hasOpts = strings.Cut(line, "$")
		if hasOpts {
			opts = "$" + opts
		}
		if rest, yes := strings.CutPrefix(line, "||"); yes {
			r.flags &^= exact
			line = rest
		} else {
			line = strings.TrimPrefix(line, "|")
		}
		r.pattern = domainPattern(strings.TrimSuffix(line, "^"))
		if r.pattern == "" {
			return r, false
		}
	}
	if opts != "" && !r.parseModifiers(opts[1:], trusted, identity) {
		return r, false
	}
	return r, true
}

func (r *ruleSpec) parseModifiers(opts string, trusted, identity bool) bool {
	var seen [6]bool
	for opt := range strings.SplitSeq(opts, ",") {
		key, value, hasValue := strings.Cut(opt, "=")
		var slot int
		switch key {
		case "important":
			r.flags |= important
		case "badfilter":
			slot = 1
			r.flags |= badfilter
		case "client":
			slot = 2
			for entry := range strings.SplitSeq(value, "|") {
				entry, negated := strings.CutPrefix(entry, "~")
				p, ok := clientPrefix(entry)
				if !ok {
					return false
				}
				if negated {
					r.extra.excludedClients = append(r.extra.excludedClients, p)
				} else {
					r.extra.clients = append(r.extra.clients, p)
				}
			}
		case "dnstype":
			slot = 3
			for entry := range strings.SplitSeq(value, "|") {
				entry, negated := strings.CutPrefix(entry, "~")
				typ, ok := dns.StringToType[strings.ToUpper(entry)]
				if !ok {
					return false
				}
				if negated {
					r.extra.excludedTypes = append(r.extra.excludedTypes, typ)
				} else {
					r.extra.types = append(r.extra.types, typ)
				}
			}
		case "denyallow":
			slot = 4
			for entry := range strings.SplitSeq(value, "|") {
				domain := domainPattern(entry)
				if domain == "" || strings.Contains(domain, "*") {
					return false
				}
				r.extra.denyallow = append(r.extra.denyallow, domain)
			}
		case "dnsrewrite":
			slot = 5
			if !hasValue && r.flags&allow != 0 {
				break
			}
			w, ok := parseRewrite(value)
			if !ok {
				return false
			}
			if trusted || (w.rr == nil && w.cname == "") {
				r.extra.rewrite = w
			}
		default:
			return false
		}
		if seen[slot] || (slot < 2 && hasValue) {
			return false
		}
		seen[slot] = true
		if identity && key != "badfilter" {
			r.mods = append(r.mods, opt)
		}
	}
	return true
}

func (r ruleSpec) identity() string {
	slices.Sort(r.mods)
	return string(r.flags&(exact|allow|important)) + r.pattern + "$" + strings.Join(r.mods, ",")
}

// Every regex branch must require some literal DNS label content.
func requiresLiteral(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpLiteral:
		for _, c := range r.Rune {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
				return true
			}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiresLiteral(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min > 0 && requiresLiteral(r.Sub[0])
	case syntax.OpConcat:
		return slices.ContainsFunc(r.Sub, requiresLiteral)
	case syntax.OpAlternate:
		for _, branch := range r.Sub {
			if !requiresLiteral(branch) {
				return false
			}
		}
		return true
	}
	return false
}

func clientPrefix(s string) (netip.Prefix, bool) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func parseRewrite(s string) (rewrite, bool) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return ipRewrite(ip), true
	}
	code, fields, long := strings.Cut(s, ";")
	rcode, known := dns.StringToRcode[strings.ToUpper(code)]
	if known && (rcode == dns.RcodeSuccess || rcode == dns.RcodeNameError || rcode == dns.RcodeRefused) {
		if !long || fields == ";" {
			return rewrite{active: true, rcode: rcode}, true
		}
		typ, value, ok := strings.Cut(fields, ";")
		if !ok || rcode != dns.RcodeSuccess || value == "" {
			return rewrite{}, false
		}
		typ = strings.ToUpper(typ)
		switch typ {
		case "CNAME":
			return cnameRewrite(value)
		case "A", "AAAA":
			ip, err := netip.ParseAddr(value)
			if err != nil || ip.Zone() != "" || (typ == "A") != ip.Is4() {
				return rewrite{}, false
			}
			return ipRewrite(ip), true
		}
		n, known := dns.StringToType[typ]
		if !known || strings.ContainsAny(value, "\r\n") {
			return rewrite{}, false
		}
		switch n {
		case dns.TypeNone, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeIXFR, dns.TypeAXFR,
			dns.TypeMAILA, dns.TypeMAILB, dns.TypeANY:
			return rewrite{}, false
		}
		rr, err := dns.NewRR("rewrite.invalid. 60 IN " + typ + " " + value)
		if err == nil && rr != nil && rr.Header().Rrtype == n {
			return rewrite{active: true, rr: rr}, true
		}
		return rewrite{}, false
	}
	if long || known {
		return rewrite{}, false
	}
	return cnameRewrite(s)
}

func ipRewrite(ip netip.Addr) rewrite {
	if ip.Is4() {
		return rewrite{active: true, rr: &dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeA}, A: ip.AsSlice()}}
	}
	return rewrite{active: true, rr: &dns.AAAA{Hdr: dns.RR_Header{Rrtype: dns.TypeAAAA}, AAAA: ip.AsSlice()}}
}

func cnameRewrite(s string) (rewrite, bool) {
	name := domainPattern(s)
	if name == "" || strings.Contains(name, "*") {
		return rewrite{}, false
	}
	return rewrite{active: true, cname: dns.Fqdn(name)}, true
}
