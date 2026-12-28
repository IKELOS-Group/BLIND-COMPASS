package filter

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

type pauseEntry struct {
	model.PauseStatus
	client netip.Prefix
}

func (e *Engine) Pause(scope model.PauseScope, d time.Duration) {
	if d <= 0 {
		e.Resume(scope)
		return
	}
	p := pauseEntry{PauseStatus: model.PauseStatus{PauseScope: scope, Until: e.opts.Clock().Add(d)}}
	if scope.Client != "" {
		client, ok := clientPrefix(scope.Client)
		if !ok {
			return
		}
		p.client = client
	}
	e.updatePause(p, true)
}

func (e *Engine) Resume(scope model.PauseScope) {
	p := pauseEntry{PauseStatus: model.PauseStatus{PauseScope: scope}}
	if scope.Client != "" {
		client, ok := clientPrefix(scope.Client)
		if !ok {
			return
		}
		p.client = client
	}
	e.updatePause(p, false)
}

func (e *Engine) updatePause(p pauseEntry, add bool) {
	for {
		old := e.pauses.Load()
		var next []pauseEntry
		if old != nil {
			now := e.opts.Clock()
			for _, v := range *old {
				if v.Until.After(now) && (v.View != p.View || v.client != p.client) {
					next = append(next, v)
				}
			}
		}
		if add {
			next = append(next, p)
		}
		var replacement *[]pauseEntry
		if len(next) != 0 {
			replacement = &next
		}
		if e.pauses.CompareAndSwap(old, replacement) {
			return
		}
	}
}

func (e *Engine) Paused() []model.PauseStatus {
	var statuses []model.PauseStatus
	if pauses := e.pauses.Load(); pauses != nil {
		now := e.opts.Clock()
		for _, p := range *pauses {
			if p.Until.After(now) {
				statuses = append(statuses, p.PauseStatus)
			}
		}
	}
	return statuses
}

func (e *Engine) isPaused(q model.FilterRequest) bool {
	if pauses := e.pauses.Load(); pauses != nil {
		now := e.opts.Clock()
		return slices.ContainsFunc(*pauses, func(p pauseEntry) bool {
			return p.Until.After(now) && (p.View == "" || p.View == q.View) &&
				(!p.client.IsValid() || p.client.Contains(q.Client))
		})
	}
	return false
}

func (e *Engine) Match(q model.FilterRequest) model.FilterVerdict {
	none := model.FilterVerdict{Action: model.FilterNone}
	s := e.current.Load()
	if s == nil || s.config.Disabled || len(s.entries) == 0 && s.checks.homographs == "" {
		return none
	}
	name := lowerDomain(q.Name)
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "\\/*") ||
		strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return none
	}
	q.Client = q.Client.Unmap()
	paused := e.isPaused(q)
	r, x, records := s.match(q, name, paused)
	if r == nil {
		// Any matching rule, an exception above all, comes before the check.
		if !paused && s.checks.homographs != "" && mixesScripts(name) {
			return s.checked(s.checks.homographs, "label mixes scripts", q)
		}
		return none
	}
	return s.verdict(r, x, records, q)
}
