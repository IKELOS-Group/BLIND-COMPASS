package upstream

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// Admitted routes are of two classes. A primary is within max_rtt_ms and
// carries the traffic. A backup passes every other check but is only within
// backup_max_rtt_ms: it gives a tunnel a route with other operators to retry
// on, and answers when every primary has failed.

// maxBackups is the number of standby routes a tunnel keeps. They are not
// counted against pool_size, which sizes the routes that carry traffic: a full
// pool of fast routes from one operator family must not crowd out the only
// other way there is.
const maxBackups = 2

// Reasons a backup route answered a lookup.
const (
	backupRetry      = "retry"
	backupLastResort = "last_resort"
)

// isBackup classes an admitted or probed route by its admission latency, so
// that a reprobe or a changed limit moves it without further bookkeeping.
func (s settings) isBackup(r *route) bool { return r.rtt > s.maxRTT }

func (s settings) split(routes []*route) (primaries, backups []*route) {
	for _, r := range routes {
		if s.isBackup(r) {
			backups = append(backups, r)
		} else {
			primaries = append(primaries, r)
		}
	}
	return primaries, backups
}

func (s settings) primaries(routes []*route) []*route {
	p, _ := s.split(routes)
	return p
}

// partnered reports a route in routes that shares no operator with r.
func partnered(routes []*route, r *route) bool {
	return slices.ContainsFunc(routes, func(o *route) bool { return operatorDisjoint(r, o) })
}

// serving is the minimum a tunnel must meet: a primary, and a route of either
// class with other operators to retry on.
func (s settings) serving(routes []*route) bool { return s.servingExcept(routes, -1) }

func (s settings) servingExcept(routes []*route, skip int) bool {
	for i, a := range routes {
		if i == skip || s.isBackup(a) {
			continue
		}
		for j, b := range routes {
			if j != skip && operatorDisjoint(a, b) {
				return true
			}
		}
	}
	return false
}

// lastResortLocked reports a tunnel whose primaries all failed and that still
// holds a backup. It is below the minimum, but lookups that have nowhere else
// to go may use it. A tunnel whose primaries merely slowed down does not count.
func (e *Engine) lastResortLocked(t *tunnel, eligible []*route) bool {
	return t.primaryLost && len(eligible) > 0 && len(e.set.primaries(eligible)) == 0
}

// usableLocked reports that a query may be sent on t's eligible routes.
func (e *Engine) usableLocked(t *tunnel, eligible []*route) bool {
	return e.set.serving(eligible) || e.lastResortLocked(t, eligible)
}

// lostLocked notes that r is leaving the pool because it failed.
func (e *Engine) lostLocked(t *tunnel, r *route) {
	if !e.set.isBackup(r) {
		t.primaryLost = true
	}
}

// trimBackupsLocked drops backups that offer no other operators than the
// primaries do, then the least useful above the limit.
func (e *Engine) trimBackupsLocked(t *tunnel) {
	primaries, backups := e.set.split(t.routes)
	eligible := e.eligibleRoutesLocked(t, t.info)
	drop := func(r *route) {
		t.routes = slices.DeleteFunc(t.routes, func(x *route) bool { return x == r })
		backups = slices.DeleteFunc(backups, func(x *route) bool { return x == r })
		if t.spare == nil {
			t.spare = map[string]time.Time{}
		}
		t.spare[r.key()] = time.Now().Add(e.opts.QuarantineFor)
	}
	if len(primaries) > 0 {
		for _, r := range slices.Clone(backups) {
			if !partnered(primaries, r) {
				drop(r)
			}
		}
	}
	rank := func(r *route) (n int) {
		if !slices.Contains(eligible, r) {
			n -= 2 // unusable now
		}
		if partnered(backups, r) {
			n++ // another backup differs from it in every operator
		}
		return n
	}
	for len(backups) > maxBackups {
		if len(primaries) == 0 {
			// Nothing to judge them by: keep what is held, so that a failure
			// of the primaries cannot swap a proven backup for a newer one
			// that shares an operator with them.
			i := slices.IndexFunc(backups, func(r *route) bool { return !slices.Contains(eligible, r) })
			if i < 0 {
				i = len(backups) - 1
			}
			drop(backups[i])
			continue
		}
		drop(slices.MinFunc(backups, func(a, b *route) int {
			if d := rank(a) - rank(b); d != 0 {
				return d
			}
			return cmp.Compare(score(b), score(a)) // the slower goes first
		}))
	}
}

// startBackupProbeLocked probes t's backups again when due. Nothing else would
// show that a route which carries no traffic has died.
func (e *Engine) startBackupProbeLocked(t *tunnel, now time.Time) {
	if e.closed || t.probing || t.ctx.Err() != nil {
		return
	}
	_, backups := e.set.split(t.routes)
	backups = slices.DeleteFunc(backups, func(r *route) bool {
		return now.Sub(r.lastProbe) < e.opts.BackupProbeInterval
	})
	if len(backups) == 0 {
		return
	}
	t.probing = true
	set, d := e.set, t.dialer
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ctx, cancel := context.WithTimeout(t.ctx, e.opts.AdmitTimeout)
		defer cancel()
		e.reprobeRoutes(ctx, t, set, d, backups)
		e.mu.Lock()
		defer e.mu.Unlock()
		t.probing = false
		e.startFillLocked(t)
	}()
}
