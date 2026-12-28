package filter

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// checks holds the IDs of the enabled Protections the resolver enforces itself.
type checks struct {
	localAddresses, homographs string
}

// protectionLists turns the enabled Protections into lists, in load order, and
// checks. Unknown IDs are ignored.
func protectionLists(enabled []string) (lists []listState, on checks, err error) {
	for _, p := range catalog.Protections() {
		if !slices.Contains(enabled, p.ID) {
			continue
		}
		switch p.Kind {
		case catalog.KindCheck:
			switch p.Check {
			case catalog.CheckLocalAddresses:
				on.localAddresses = p.ID
			case catalog.CheckIDNHomographs:
				on.homographs = p.ID
			}
		case catalog.KindEmbedded:
			body, ok := catalog.Entries(p.ID)
			if !ok {
				return nil, on, fmt.Errorf("protection %q: embedded list is missing", p.ID)
			}
			lists = append(lists, listState{
				protection: p.ID, embedded: true, body: body,
				config: model.BlocklistConfig{Name: p.Name, Format: "adblock"},
				status: model.ListStatus{Name: p.Name},
			})
		case catalog.KindLists:
			for _, s := range p.Sources {
				location, err := listURL(s.URL)
				if err != nil {
					return nil, on, fmt.Errorf("protection %q: %w", p.ID, err)
				}
				lists = append(lists, listState{
					protection: p.ID, location: *location,
					config: model.BlocklistConfig{Name: s.Name, URL: s.URL, Format: s.Format},
					status: model.ListStatus{Name: s.Name, URL: s.URL},
				})
			}
		}
	}
	return lists, on, nil
}

// Protections reports every Protection and the shared rule budget.
func (e *Engine) Protections() model.ProtectionsStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := model.ProtectionsStatus{Budget: model.RuleBudget{Limit: e.ruleLimit}}
	if s := e.current.Load(); s != nil {
		out.Budget.Used = len(s.entries)
	}
	for _, p := range catalog.Protections() {
		status := model.ProtectionStatus{
			ID: p.ID, Name: p.Name, Description: p.Description, Recommended: p.Recommended,
			Warning: p.Warning, Kind: p.Kind, Enabled: slices.Contains(e.protections, p.ID),
			State: model.ProtectionOff, Sources: []model.ProtectionSource{},
		}
		var failed, waiting bool
		for i := range e.lists {
			l := &e.lists[i]
			if l.protection != p.ID {
				continue
			}
			status.Rules += l.status.Rules
			reported := l.reported(e.ruleLimit)
			if l.embedded {
				failed, status.LastError = l.over, reported.LastError
				continue
			}
			failed = failed || reported.LastError != "" && reported.Rules == 0
			waiting = waiting || l.body == "" || l.over
			status.Sources = append(status.Sources, model.ProtectionSource{
				Name: reported.Name, URL: reported.URL, Rules: reported.Rules,
				UpdatedAt: reported.UpdatedAt, LastError: reported.LastError,
			})
		}
		// A Protection that is off still names where its rules would come from.
		if !status.Enabled {
			for _, s := range p.Sources {
				status.Sources = append(status.Sources, model.ProtectionSource{Name: s.Name, URL: s.URL})
			}
		}
		switch {
		case !status.Enabled || e.blocking.Disabled:
		case failed:
			status.State = model.ProtectionFailed
		case waiting:
			status.State = model.ProtectionWaiting
		default:
			status.State = model.ProtectionActive
		}
		out.Protections = append(out.Protections, status)
	}
	return out
}

func (s *snapshot) checked(protection, rule string, q model.FilterRequest) model.FilterVerdict {
	v := model.FilterVerdict{Action: model.FilterBlock, Rule: rule, Protection: protection}
	s.blockedAnswer(&v, q)
	return v
}

// CheckAnswer blocks an answer from upstream or the cache that points into the
// local network. The pipeline decides which answers are subject to it.
func (e *Engine) CheckAnswer(q model.FilterRequest, answer []dns.RR) model.FilterVerdict {
	none := model.FilterVerdict{Action: model.FilterNone}
	s := e.current.Load()
	if s == nil || s.config.Disabled || s.checks.localAddresses == "" || !slices.ContainsFunc(answer, pointsLocal) {
		return none
	}
	q.Client = q.Client.Unmap()
	if e.isPaused(q) {
		return none
	}
	return s.checked(s.checks.localAddresses, "answer contains a local network address", q)
}

// 100.64.0.0/10 is left out on purpose: overlay networks such as Tailscale use it.
var localPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func pointsLocal(rr dns.RR) bool {
	var raw []byte
	switch v := rr.(type) {
	case *dns.A:
		raw = v.A
	case *dns.AAAA:
		raw = v.AAAA
	default:
		return false
	}
	ip, ok := netip.AddrFromSlice(raw)
	return ok && containsIP(localPrefixes, ip.Unmap())
}

// Scripts that are normally written together.
var scriptSets = [][]string{
	{"Latin", "Han", "Hiragana", "Katakana"},
	{"Latin", "Han", "Bopomofo"},
	{"Latin", "Han", "Hangul"},
}

// mixesScripts reports whether any internationalised label of a lower-case
// ASCII name combines scripts that do not belong together.
func mixesScripts(name string) bool {
	for label := range strings.SplitSeq(name, ".") {
		if !strings.HasPrefix(label, "xn--") {
			continue
		}
		decoded, err := idna.Punycode.ToUnicode(label)
		if err != nil {
			continue
		}
		var used []string
		for _, r := range decoded {
			if script := scriptOf(r); script != "" && !slices.Contains(used, script) {
				used = append(used, script)
			}
		}
		if len(used) > 1 && !slices.ContainsFunc(scriptSets, func(set []string) bool {
			return !slices.ContainsFunc(used, func(script string) bool { return !slices.Contains(set, script) })
		}) {
			return true
		}
	}
	return false
}

// scriptOf is empty for characters shared between scripts.
func scriptOf(r rune) string {
	if unicode.In(r, unicode.Common, unicode.Inherited) {
		return ""
	}
	for name, table := range unicode.Scripts {
		if unicode.Is(table, r) {
			return name
		}
	}
	return ""
}
