// Package views classifies DNS clients into configured views.
package views

import (
	"fmt"
	"net/netip"
	"slices"

	"blind-compass/internal/model"
)

type rule struct {
	config   model.ViewConfig
	prefixes []netip.Prefix
}

// Classifier is an immutable, ordered set of view rules.
type Classifier struct {
	rules []rule
}

var _ model.ViewClassifier = (*Classifier)(nil)

// New validates and snapshots the configured views.
func New(configs []model.ViewConfig) (*Classifier, error) {
	c := &Classifier{rules: make([]rule, 0, len(configs))}
	names := make(map[string]bool, len(configs))
	for i, config := range configs {
		if config.Name == "" || names[config.Name] {
			return nil, fmt.Errorf("view %d: empty or duplicate name %q", i, config.Name)
		}
		names[config.Name] = true
		switch config.Action {
		case "":
			config.Action = model.ViewAllow
		case model.ViewAllow, model.ViewRefuse, model.ViewDrop:
		default:
			return nil, fmt.Errorf("view %q: invalid action %q", config.Name, config.Action)
		}
		r := rule{config: clone(config)}
		for _, cidr := range config.ClientCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, fmt.Errorf("view %q: %w", config.Name, err)
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			r.prefixes = append(r.prefixes, p.Masked())
		}
		c.rules = append(c.rules, r)
	}
	return c, nil
}

// Classify returns the first matching view, with independently owned slices.
func (c *Classifier) Classify(listener string, client netip.Addr) (model.ViewConfig, bool) {
	client = client.WithZone("").Unmap()
	for _, r := range c.rules {
		if len(r.config.Listeners) != 0 && !slices.Contains(r.config.Listeners, listener) {
			continue
		}
		if len(r.prefixes) == 0 {
			return clone(r.config), true
		}
		for _, p := range r.prefixes {
			if p.Contains(client) {
				return clone(r.config), true
			}
		}
	}
	return model.ViewConfig{}, false
}

func clone(config model.ViewConfig) model.ViewConfig {
	config.Listeners = slices.Clone(config.Listeners)
	config.ClientCIDRs = slices.Clone(config.ClientCIDRs)
	return config
}
