package app

import (
	"reflect"
	"slices"

	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

// sameZoneAudience accounts for the first-match ordering of views. Earlier
// rules can change who reaches a scoped view even if its own rule is unchanged.
func sameZoneAudience(scope []string, previous, next []model.ViewConfig) bool {
	if len(scope) == 0 {
		return reflect.DeepEqual(previous, next)
	}
	for _, name := range scope {
		index := slices.IndexFunc(next, func(v model.ViewConfig) bool { return name == v.Name })
		if index < 0 || index >= len(previous) || !reflect.DeepEqual(previous[:index+1], next[:index+1]) {
			return false
		}
	}
	return true
}

// zoneGuard merges overlapping scopes so even invalid revisions can be
// covered by a single immutable NXDOMAIN engine.
func zoneGuard(configs []model.ZoneConfig) *authzone.Engine {
	byName := make(map[string]model.ZoneConfig)
	for _, z := range configs {
		if _, ok := dns.IsDomainName(z.Name); !ok || z.Name == "" {
			continue
		}
		name := dns.CanonicalName(z.Name)
		scope, exists := byName[name]
		if !exists {
			scope = model.ZoneConfig{Name: name, Policy: model.ZoneNXDomain}
		}
		switch {
		case len(z.Views) == 0:
			scope.Views = nil
		case !exists || scope.Views != nil:
			for _, view := range z.Views {
				if view != "" && !slices.Contains(scope.Views, view) {
					scope.Views = append(scope.Views, view)
				}
			}
			if len(scope.Views) == 0 {
				continue
			}
		}
		byName[name] = scope
	}
	guards := make([]model.ZoneConfig, 0, len(byName))
	for _, scope := range byName {
		guards = append(guards, scope)
	}
	// These configs have canonical unique names, deduplicated views, and no data to load.
	engine, _ := authzone.Build(guards, authzone.Options{})
	return engine
}

type guardedZones struct {
	base  *authzone.Engine
	guard *authzone.Engine
}

func (z guardedZones) Lookup(view string, q dns.Question) model.AuthResult {
	var answer model.AuthResult
	if z.base != nil {
		answer = z.base.Lookup(view, q)
	}
	fallback := z.guard.Lookup(view, q)
	if fallback.Handled && (!answer.Handled ||
		(fallback.Zone != answer.Zone && dns.IsSubDomain(answer.Zone, fallback.Zone))) {
		return fallback
	}
	return answer
}
