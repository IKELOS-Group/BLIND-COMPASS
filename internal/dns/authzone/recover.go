package authzone

import (
	"maps"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

// Recover builds the usable zones in configs and returns the scopes that
// failed. Reusing a previous zone requires the caller to confirm its scope
// and classifier are unchanged.
func Recover(configs []model.ZoneConfig, options Options, previous *Engine, reuse func(model.ZoneConfig) bool) (*Engine, []model.ZoneConfig) {
	e := newEngine()
	scopes := make(map[string]map[string]bool)
	conflicts := make(map[string]bool)
	for _, z := range configs {
		name := dns.CanonicalName(z.Name)
		if checkScope(scopes, name, z.Views) != nil {
			conflicts[name] = true
		}
	}
	var failed []model.ZoneConfig
	for _, z := range configs {
		name := dns.CanonicalName(z.Name)
		if conflicts[name] {
			failed = append(failed, z)
			continue
		}
		part, err := Build([]model.ZoneConfig{z}, options)
		if err == nil {
			maps.Copy(e.global, part.global)
			for view, zones := range part.views {
				for _, compiled := range zones {
					e.setViewZone(view, compiled)
				}
			}
			continue
		}
		failed = append(failed, z)
		if previous == nil || !reuse(z) {
			continue
		}
		if len(z.Views) == 0 {
			if global := previous.global[name]; global != nil {
				e.global[name] = global
				for view, zones := range previous.views {
					if compiled := zones[name]; compiled != nil {
						e.setViewZone(view, compiled)
					}
				}
			}
		} else {
			for _, view := range z.Views {
				if compiled := previous.views[view][name]; compiled != nil {
					e.setViewZone(view, compiled)
				}
			}
		}
	}
	e.indexReverse()
	return e, failed
}

func (e *Engine) setViewZone(view string, z *zone) {
	if e.views[view] == nil {
		e.views[view] = make(map[string]*zone)
	}
	e.views[view][z.name] = z
}
