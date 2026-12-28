package ikelos

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

type coreToken struct {
	word string
	line int
}

type coreStatement struct {
	args     []string
	children []coreStatement
	line     int
}

func coreTokens(data string) ([]coreToken, error) {
	var tokens []coreToken
	line := 1
	for len(data) > 0 {
		switch data[0] {
		case '\n':
			tokens = append(tokens, coreToken{"\n", line})
			line++
			data = data[1:]
		case ' ', '\t', '\r':
			data = data[1:]
		case '#':
			if end := strings.IndexByte(data, '\n'); end >= 0 {
				data = data[end:]
			} else {
				data = ""
			}
		case '"', '`':
			quote, start := data[0], line
			i := 1
			for ; i < len(data) && data[i] != quote; i++ {
				if data[i] == '\n' {
					line++
				}
				if quote == '"' && data[i] == '\\' && i+1 < len(data) && data[i+1] == '"' {
					i++
				}
			}
			if i == len(data) {
				return nil, fmt.Errorf("Corefile:%d: unterminated quoted value", start)
			}
			tokens = append(tokens, coreToken{strings.ReplaceAll(data[1:i], `\"`, `"`), start})
			data = data[i+1:]
		default:
			i := strings.IndexAny(data, " \t\r\n")
			if i < 0 {
				i = len(data)
			}
			tokens = append(tokens, coreToken{data[:i], line})
			data = data[i:]
		}
	}
	return tokens, nil
}

func coreStatements(tokens []coreToken, depth int) ([]coreStatement, []coreToken, error) {
	var out []coreStatement
	if depth > 64 {
		return nil, nil, errors.New("Corefile nesting is too deep")
	}
	for len(tokens) > 0 {
		first := tokens[0]
		switch first.word {
		case "\n":
			tokens = tokens[1:]
			continue
		case "}":
			if depth == 0 {
				return nil, nil, fmt.Errorf("Corefile:%d: unexpected closing brace", first.line)
			}
			return out, tokens[1:], nil
		}
		stmt := coreStatement{line: first.line}
		for len(tokens) > 0 {
			word := tokens[0].word
			if word == "\n" || word == "{" || word == "}" {
				break
			}
			stmt.args = append(stmt.args, word)
			tokens = tokens[1:]
		}
		if len(stmt.args) == 0 {
			return nil, nil, fmt.Errorf("Corefile:%d: expected directive or server addresses", first.line)
		}
		if len(tokens) > 0 && tokens[0].word == "{" {
			var err error
			stmt.children, tokens, err = coreStatements(tokens[1:], depth+1)
			if err != nil {
				return nil, nil, err
			}
		}
		out = append(out, stmt)
	}
	if depth != 0 {
		return nil, nil, errors.New("Corefile: unclosed block")
	}
	return out, nil, nil
}

func (in *importer) readCorefile(path, zoneDir string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open Corefile directory: %w", err)
	}
	defer root.Close()
	data, err := readLocal(root, filepath.Base(path))
	if err != nil {
		return fmt.Errorf("read Corefile: %w", err)
	}
	var zoneRoot *os.Root
	if zoneDir != "" {
		zoneRoot, err = os.OpenRoot(zoneDir)
		if err != nil {
			return fmt.Errorf("open Corefile zone directory: %w", err)
		}
		defer zoneRoot.Close()
	}
	return in.importCore(data, root, zoneRoot)
}

func (in *importer) importCore(data []byte, root, zoneRoot *os.Root) error {
	tokens, err := coreTokens(string(data))
	if err != nil {
		return err
	}
	stmts, _, err := coreStatements(tokens, 0)
	if err != nil {
		return err
	}
	existing := slices.Clone(in.cfg.Listeners)
	for i, stmt := range stmts {
		in.coreServer(stmt, i+1, root, zoneRoot, existing)
	}
	return nil
}

type coreAddress struct {
	zone string
	bind netip.Addr
	port uint16
}

func parseCoreAddress(raw string) (coreAddress, bool) {
	raw, _ = strings.CutPrefix(raw, "dns://")
	if strings.Contains(raw, "://") {
		return coreAddress{}, false
	}
	host, port := raw, uint64(53)
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		port, err = strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return coreAddress{}, false
		}
	}
	if host == "" {
		host = "."
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return coreAddress{zone: ".", bind: ip, port: uint16(port)}, true
	}
	return coreAddress{zone: normalizedName(host), port: uint16(port)}, usableName(host) && !strings.Contains(host, ":")
}

type aclRule struct {
	action string
	cidrs  []string
}

func (in *importer) coreServer(stmt coreStatement, index int, root, zoneRoot *os.Root, existing []model.ListenerConfig) {
	path := linePath("Corefile", stmt.line)
	if stmt.args[0] == "import" || strings.HasPrefix(stmt.args[0], "(") || stmt.children == nil {
		in.warn(path, "unsupported Corefile import, snippet or server declaration")
		return
	}
	var zones []string
	var addresses []coreAddress
	for _, arg := range stmt.args {
		address, ok := parseCoreAddress(arg)
		if !ok {
			in.warn(path, "unsupported server address")
			continue
		}
		addresses = append(addresses, address)
		zones = addUnique(zones, address.zone)
	}
	if len(addresses) == 0 {
		return
	}
	// Reserve files in unconvertible or deny-only blocks as well, so general
	// BIND discovery cannot publish their scoped zone data in every view.
	converted := false
	defer func() {
		if converted {
			return
		}
		for _, d := range stmt.children {
			switch d.args[0] {
			case "file":
				in.coreFile(d, zones, nil, root, zoneRoot)
			case "auto":
				in.coreAuto(d, zones, nil, root, zoneRoot)
			}
		}
	}()

	var binds []netip.Addr
	var viewName string
	var viewCIDRs []string
	var acl []aclRule
	for _, directive := range stmt.children {
		source := linePath("Corefile", directive.line)
		switch directive.args[0] {
		case "bind":
			for _, value := range directive.args[1:] {
				ip, err := netip.ParseAddr(value)
				if err != nil {
					in.warn(source, "bind requires an IP literal")
					return
				}
				binds = addUnique(binds, ip)
			}
			if len(binds) == 0 || len(directive.children) != 0 {
				in.warn(source, "unsupported bind directive")
				return
			}
		case "view":
			name, cidrs, ok := parseCoreView(directive)
			if !ok {
				in.warn(source, "view expression cannot be represented as client CIDRs, server block skipped")
				return
			}
			if viewName != "" {
				cidrs, ok = intersectCIDRs(viewCIDRs, cidrs)
				if !ok {
					return
				}
			}
			viewName, viewCIDRs = name, cidrs
		case "acl":
			rules, ok := parseCoreACL(directive)
			if !ok {
				in.warn(source, "ACL cannot be represented by client CIDR views, server block skipped")
				return
			}
			acl = append(acl, rules...)
		}
	}
	var listeners []string
	for _, address := range addresses {
		ips := binds
		if address.bind.IsValid() && len(ips) == 0 {
			ips = []netip.Addr{address.bind}
		}
		if len(ips) == 0 {
			for _, l := range existing {
				bind, err := netip.ParseAddrPort(l.Address)
				if err == nil && l.Protocol == model.ProtoDNS && bind.Port() == address.port {
					ips = append(ips, bind.Addr())
				}
			}
		}
		if len(ips) == 0 {
			ips = []netip.Addr{netip.IPv6Unspecified()}
		}
		for _, ip := range ips {
			label := fmt.Sprintf("core-%d", index)
			listeners = addUnique(listeners, in.bind(label, netip.AddrPortFrom(ip, address.port)))
		}
	}
	if viewName == "" {
		for _, v := range in.cfg.Views {
			if len(v.Listeners) != 0 && slices.Equal(v.Listeners, listeners) && (v.Name == "lan" || v.Name == "tailnet" || strings.HasPrefix(v.Name, "core-")) {
				viewName = v.Name
				break
			}
		}
		if viewName == "" {
			viewName = fmt.Sprintf("core-%d", index)
		}
	}
	views := in.coreViews(viewName, listeners, viewCIDRs, acl, path)
	if len(views) == 0 {
		return
	}
	converted = true

	for _, d := range stmt.children {
		source := linePath("Corefile", d.line)
		switch d.args[0] {
		case "bind", "acl", "view":
		case "file":
			in.coreFile(d, zones, views, root, zoneRoot)
		case "auto":
			in.coreAuto(d, zones, views, root, zoneRoot)
		case "template":
			in.coreTemplate(d, zones, views)
		case "hosts":
			in.coreHosts(d, zones, views, root, zoneRoot)
		default:
			in.warn(source, "unmapped CoreDNS directive")
		}
	}
}

var (
	coreCIDR = regexp.MustCompile(`^incidr\s*\(\s*client_ip\s*\(\s*\)\s*,\s*['"]([^'"]+)['"]\s*\)$`)
	coreIP   = regexp.MustCompile(`^client_ip\s*\(\s*\)\s*==\s*['"]([^'"]+)['"]$`)
)

func parseCoreView(d coreStatement) (string, []string, bool) {
	if len(d.args) != 2 || len(d.children) == 0 {
		return "", nil, false
	}
	var cidrs []string
	for _, expr := range d.children {
		if len(expr.args) < 2 || expr.args[0] != "expr" {
			return "", nil, false
		}
		var alternatives []string
		for term := range strings.SplitSeq(strings.Join(expr.args[1:], " "), "||") {
			var intersection []string
			possible := true
			for factor := range strings.SplitSeq(term, "&&") {
				match := coreCIDR.FindStringSubmatch(strings.TrimSpace(factor))
				if match == nil {
					match = coreIP.FindStringSubmatch(strings.TrimSpace(factor))
				}
				if match == nil {
					return "", nil, false
				}
				cidr, ok := hostCIDR(match[1])
				if !ok {
					return "", nil, false
				}
				if possible {
					intersection, possible = intersectCIDRs(intersection, []string{cidr})
				}
			}
			if possible {
				alternatives = addUnique(alternatives, intersection...)
			}
		}
		var ok bool
		cidrs, ok = intersectCIDRs(cidrs, alternatives)
		if !ok || len(alternatives) == 0 {
			return "", nil, false
		}
	}
	return d.args[1], cidrs, true
}

func intersectCIDRs(a, b []string) ([]string, bool) {
	if len(a) == 0 {
		return b, true
	}
	if len(b) == 0 {
		return a, true
	}
	var out []string
	for _, first := range a {
		p, err := netip.ParsePrefix(first)
		if err != nil {
			continue
		}
		for _, second := range b {
			q, err := netip.ParsePrefix(second)
			if err != nil {
				continue
			}
			switch {
			case p.Bits() <= q.Bits() && p.Contains(q.Addr()):
				out = addUnique(out, second)
			case q.Bits() <= p.Bits() && q.Contains(p.Addr()):
				out = addUnique(out, first)
			}
		}
	}
	return out, len(out) > 0
}

func parseCoreACL(d coreStatement) ([]aclRule, bool) {
	if len(d.args) > 1 && !slices.Equal(d.args[1:], []string{"."}) {
		return nil, false
	}
	var rules []aclRule
	for _, s := range d.children {
		var rule aclRule
		switch s.args[0] {
		case "allow":
			rule.action = model.ViewAllow
		case "block":
			rule.action = model.ViewRefuse
		case "drop":
			rule.action = model.ViewDrop
		default:
			return nil, false
		}
		args := s.args[1:]
		if len(args) >= 2 && args[0] == "type" && args[1] == "*" {
			args = args[2:]
		}
		if len(args) != 0 {
			if args[0] != "net" || len(args) < 2 {
				return nil, false
			}
			if !slices.Contains(args[1:], "*") {
				for _, value := range args[1:] {
					cidr, ok := hostCIDR(value)
					if !ok {
						return nil, false
					}
					rule.cidrs = addUnique(rule.cidrs, cidr)
				}
			}
		}
		if len(rules) > 0 && rules[len(rules)-1].action == rule.action && len(rules[len(rules)-1].cidrs) != 0 && len(rule.cidrs) != 0 {
			rules[len(rules)-1].cidrs = addUnique(rules[len(rules)-1].cidrs, rule.cidrs...)
		} else {
			rules = append(rules, rule)
		}
		if len(rule.cidrs) == 0 {
			break
		}
	}
	return rules, true
}

func (in *importer) coreViews(name string, listeners, cidrs []string, rules []aclRule, path string) []string {
	base := model.ViewConfig{Name: name, Listeners: listeners, ClientCIDRs: cidrs, Action: model.ViewAllow}
	insert := len(in.cfg.Views)
	if i := slices.IndexFunc(in.cfg.Views, func(v model.ViewConfig) bool { return v.Name == name }); i >= 0 {
		old := in.cfg.Views[i]
		var overlap bool
		base.ClientCIDRs, overlap = intersectCIDRs(old.ClientCIDRs, cidrs)
		if !overlap {
			in.warn(path, "view CIDRs do not overlap the existing view")
			return nil
		}
		// Repeated blocks on different listeners can share data only when their
		// client scope and ACL are otherwise the same.
		if len(rules) == 0 && slices.Equal(old.ClientCIDRs, base.ClientCIDRs) && (old.Action == "" || old.Action == model.ViewAllow) {
			in.cfg.Views[i].Listeners = addUnique(old.Listeners, listeners...)
			return []string{name}
		}
		if old.Action != "" {
			base.Action = old.Action
		}
		base.NoBlocking, base.NoUpstream = old.NoBlocking, old.NoUpstream
		in.cfg.Views = slices.Delete(in.cfg.Views, i, i+1)
		insert = i
	}
	if len(rules) == 0 || len(rules[len(rules)-1].cidrs) != 0 {
		rules = append(rules, aclRule{action: base.Action})
	}
	var allowed []string
	var views []model.ViewConfig
	for i, rule := range rules {
		networks, ok := intersectCIDRs(base.ClientCIDRs, rule.cidrs)
		if !ok {
			continue
		}
		view := base
		view.ClientCIDRs = networks
		view.Action = rule.action
		if base.Action != model.ViewAllow {
			view.Action = base.Action
		}
		if view.Action != model.ViewAllow || len(allowed) > 0 {
			view.Name = fmt.Sprintf("%s-acl-%d", name, i+1)
			for in.view(view.Name) != nil {
				view.Name += "-"
			}
		}
		if view.Action == model.ViewAllow {
			allowed = append(allowed, view.Name)
		}
		views = append(views, view)
	}
	in.cfg.Views = slices.Insert(in.cfg.Views, insert, views...)
	return allowed
}

func directiveZones(args, server []string) []string {
	if len(args) == 0 {
		return server
	}
	zones := make([]string, 0, len(args))
	for _, zone := range args {
		if usableName(zone) {
			zones = addUnique(zones, normalizedName(zone))
		}
	}
	return zones
}

func localCoreFile(path string, root, zoneRoot *os.Root) (*os.Root, string) {
	if !filepath.IsLocal(path) && !filepath.IsAbs(path) {
		return nil, ""
	}
	candidates := []struct {
		root *os.Root
		name string
	}{{root, path}, {zoneRoot, path}, {zoneRoot, filepath.Base(path)}, {root, filepath.Base(path)}}
	for _, c := range candidates {
		if c.root == nil || !filepath.IsLocal(c.name) {
			continue
		}
		info, err := c.root.Stat(c.name)
		if err == nil && info.Mode().IsRegular() {
			return c.root, c.name
		}
	}
	return nil, ""
}

func (in *importer) coreFile(d coreStatement, server, views []string, root, zoneRoot *os.Root) {
	path := linePath("Corefile", d.line)
	if len(d.args) < 2 {
		in.warn(path, "file directive requires a zone file")
		return
	}
	source, file := localCoreFile(d.args[1], root, zoneRoot)
	if source == nil {
		in.warn(path, "zone file not found in the provided source directories")
		return
	}
	in.consumed[zoneFileKey(source, file)] = true
	if len(views) == 0 {
		return
	}
	for _, origin := range directiveZones(d.args[2:], server) {
		if origin == "." && len(d.args) == 2 {
			origin = ""
		}
		in.readZone(source, file, origin, views, model.ZoneAuthoritative, path)
	}
}

func (in *importer) coreAuto(d coreStatement, server, views []string, root, zoneRoot *os.Root) {
	path := linePath("Corefile", d.line)
	dir, expression, origin := ".", `db\.(.*)`, "{1}"
	for _, child := range d.children {
		switch child.args[0] {
		case "directory":
			if len(child.args) != 2 && len(child.args) != 4 {
				in.warn(path, "invalid auto directory directive")
				return
			}
			dir = child.args[1]
			if len(child.args) == 4 {
				expression, origin = child.args[2], child.args[3]
			}
		case "reload":
		default:
			in.warn(linePath("Corefile", child.line), "unmapped auto option")
		}
	}
	match, err := regexp.Compile(expression)
	if err != nil {
		in.warn(path, "invalid auto zone filename pattern")
		return
	}
	var names []fs.DirEntry
	source := root
	if filepath.IsLocal(dir) {
		names, err = fs.ReadDir(root.FS(), dir)
	}
	if (err != nil || names == nil || dir == ".") && zoneRoot != nil {
		source = zoneRoot
		if filepath.IsLocal(dir) {
			names, err = fs.ReadDir(source.FS(), dir)
		}
		if err != nil || names == nil {
			dir = "."
			names, err = fs.ReadDir(source.FS(), dir)
		}
	}
	if err != nil || names == nil {
		in.warn(path, "auto directory not found in the provided source directories")
		return
	}
	zones := directiveZones(d.args[1:], server)
	for _, entry := range names {
		captures := match.FindStringSubmatch(entry.Name())
		if entry.IsDir() || len(captures) == 0 {
			continue
		}
		zone := origin
		for i, value := range captures {
			zone = strings.ReplaceAll(zone, fmt.Sprintf("{%d}", i), value)
		}
		if strings.ContainsAny(zone, "{}") || !usableName(zone) {
			in.warn(path, "auto origin template did not yield a DNS name")
			continue
		}
		zone = normalizedName(zone)
		if slices.Contains(zones, ".") || slices.Contains(zones, zone) {
			file := filepath.Join(dir, entry.Name())
			in.consumed[zoneFileKey(source, file)] = true
			if len(views) != 0 {
				in.readZone(source, file, zone, views, model.ZoneAuthoritative, path)
			}
		}
	}
}

func (in *importer) coreTemplate(d coreStatement, server, views []string) {
	path := linePath("Corefile", d.line)
	if len(d.args) < 3 || !slices.Contains([]string{"IN", "ANY"}, strings.ToUpper(d.args[1])) || strings.ToUpper(d.args[2]) != "ANY" {
		in.warn(path, "template class or type cannot be represented by a zone policy")
		return
	}
	var patterns []string
	nxdomain := false
	for _, child := range d.children {
		switch child.args[0] {
		case "rcode":
			nxdomain = len(child.args) == 2 && strings.EqualFold(child.args[1], "NXDOMAIN")
		case "match":
			patterns = append(patterns, child.args[1:]...)
		case "fallthrough":
		default:
			in.warn(linePath("Corefile", child.line), "unmapped template option")
		}
	}
	if !nxdomain {
		in.warn(path, "template does not produce NXDOMAIN")
		return
	}
	zones := directiveZones(d.args[3:], server)
	if len(patterns) != 0 && !slices.Contains(patterns, ".*") && !slices.Contains(patterns, "^.*$") {
		var matches []string
		for _, pattern := range patterns {
			name, ok := literalTemplateName(pattern)
			if !ok || !slices.ContainsFunc(zones, func(z string) bool { return dns.IsSubDomain(z, name) }) {
				in.warn(path, "template regexp cannot be represented by a zone policy")
				continue
			}
			matches = addUnique(matches, name)
			in.warn(path, "template match is represented as a subtree NXDOMAIN policy")
		}
		zones = matches
	}
	for _, zone := range zones {
		in.addZone(model.ZoneConfig{Name: zone, Views: views, Policy: model.ZoneNXDomain})
	}
}

var literalDNS = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:\\\.[a-zA-Z0-9_-]+)*(?:\\\.)?$`)

func literalTemplateName(pattern string) (string, bool) {
	pattern, bounded := strings.CutSuffix(pattern, "$")
	if !bounded {
		return "", false
	}
	pattern, _ = strings.CutPrefix(pattern, "(?i)")
	start, anchored := strings.CutPrefix(pattern, "^")
	suffix := false
	for _, prefix := range []string{`.*\.`, `.+\.`, `(.*\.)?`, `(?:.*\.)?`} {
		if value, ok := strings.CutPrefix(start, prefix); ok {
			start, suffix = value, true
			break
		}
	}
	if (!anchored && !suffix) || !literalDNS.MatchString(start) || (suffix && !strings.HasSuffix(start, `\.`)) {
		return "", false
	}
	name := normalizedName(strings.ReplaceAll(start, `\.`, "."))
	return name, usableName(name)
}

func (in *importer) coreHosts(d coreStatement, server, views []string, root, zoneRoot *os.Root) {
	path := linePath("Corefile", d.line)
	zones := server
	var lines [][]string
	if len(d.args) >= 2 {
		zones = directiveZones(d.args[2:], server)
		source, file := localCoreFile(d.args[1], root, zoneRoot)
		if source != nil {
			data, err := readLocal(source, file)
			if err == nil {
				for line := range strings.SplitSeq(string(data), "\n") {
					line, _, _ = strings.Cut(line, "#")
					if args := strings.Fields(line); len(args) > 0 {
						lines = append(lines, args)
					}
				}
			} else {
				in.warn(path, "hosts file could not be read")
			}
		} else {
			in.warn(path, "hosts file not found in the provided source directories")
		}
	}
	ttl, reverse := uint32(3600), true
	fallthroughHost := false
	for _, child := range d.children {
		switch child.args[0] {
		case "ttl":
			if len(child.args) == 2 {
				if seconds, err := strconv.ParseUint(child.args[1], 10, 32); err == nil {
					ttl = uint32(seconds)
				} else {
					in.warn(linePath("Corefile", child.line), "invalid hosts TTL")
				}
			}
		case "no_reverse":
			reverse = false
		case "fallthrough":
			fallthroughHost = true
			if len(child.args) > 1 {
				in.warn(linePath("Corefile", child.line), "hosts fallthrough applies to all imported host records")
			}
		case "reload":
		default:
			lines = append(lines, child.args)
		}
	}
	if len(lines) != 0 && !fallthroughHost {
		in.warn(path, "hosts misses use fallthrough on the imported host zones")
	}
	byZone := make(map[string]*model.ZoneConfig)
	var order []string
	for _, fields := range lines {
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || len(fields) < 2 {
			in.warn(path, "invalid hosts entry skipped")
			continue
		}
		for _, host := range fields[1:] {
			name, owner := host, "@"
			if suffix, ok := strings.CutPrefix(host, "*."); ok {
				name, owner = suffix, "*"
			}
			name = normalizedName(name)
			if !usableName(name) || !slices.ContainsFunc(zones, func(zone string) bool { return dns.IsSubDomain(zone, name) }) {
				continue
			}
			z := byZone[name]
			if z == nil {
				order = append(order, name)
				z = &model.ZoneConfig{Name: name, Views: views, Policy: model.ZoneFallthrough}
				byZone[name] = z
			}
			z.AutoPTR = z.AutoPTR || reverse && owner != "*"
			typ := "AAAA"
			if ip.Is4() {
				typ = "A"
			}
			z.Records = addUniqueRecord(z.Records, model.RecordConfig{Name: owner, Type: typ, TTL: ttl, Value: ip.String()})
		}
	}
	for _, name := range order {
		in.addZone(*byZone[name])
	}
}
