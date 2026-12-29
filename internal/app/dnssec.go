package app

import (
	"context"
	"time"

	"github.com/miekg/dns"

	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

const (
	// prewarmInterval is how often cached keys near expiry are fetched again.
	prewarmInterval = 5 * time.Minute
	prewarmPoll     = 2 * time.Second
	prewarmTimeout  = 30 * time.Second
)

// prewarmZones are the top-level domains whose keys are fetched ahead of use.
var prewarmZones = []string{
	"com", "net", "org", "io", "dev", "app", "co", "me", "info", "ai", "xyz",
	"uk", "de", "nl", "fr", "eu", "ca", "au", "jp", "us", "gov", "edu",
}

// newValidator returns nil when validation is switched off.
func newValidator(cfg model.DNSSECConfig) (*dnssec.Validator, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	o := dnssec.Options{NegativeTrustAnchors: cfg.NegativeTrustAnchors}
	for _, text := range cfg.TrustAnchors {
		ds, err := model.ParseTrustAnchor(text)
		if err != nil {
			return nil, err
		}
		o.TrustAnchors = append(o.TrustAnchors, ds)
	}
	return dnssec.New(o), nil
}

func (a *App) validator() *dnssec.Validator {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	return a.curValidator
}

// runPrewarm fetches the keys of the root and common top-level domains when a
// tunnel first has a route, and again before they expire.
func (a *App) runPrewarm(interval time.Duration) {
	defer a.wg.Done()
	tick := time.NewTicker(min(prewarmPoll, interval))
	defer tick.Stop()
	var (
		warmed  *dnssec.Validator
		last    time.Time
		tunnels = map[string]bool{}
	)
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
		}
		v := a.validator()
		if v == nil {
			continue
		}
		fresh := false
		current := map[string]bool{}
		for _, r := range a.engine.Status().Routes {
			if r.State == "active" {
				fresh = fresh || !tunnels[r.TunnelID]
				current[r.TunnelID] = true
			}
		}
		tunnels = current
		if len(current) == 0 || (v == warmed && !fresh && time.Since(last) < interval) {
			continue
		}
		warmed, last = v, time.Now()
		ctx, cancel := context.WithTimeout(model.WithPrimaryRoutes(a.ctx), prewarmTimeout)
		err := v.Refresh(ctx, prewarmZones, 2*interval, dnsserver.PrewarmFetch(a.engine))
		cancel()
		if err != nil && a.ctx.Err() == nil {
			a.log.Warn("DNSSEC prewarm failed", "error", err)
			a.event(model.EventWarn, "daemon", "failed", "DNSSEC prewarm", "Some DNSSEC keys could not be fetched ahead of use.")
		}
	}
}

// validateTrace adds our own verdict to the traced lookup of q, retry
// included, as a client with the traced flags would see it.
func (a *App) validateTrace(ctx context.Context, v *dnssec.Validator, q *dns.Msg, do bool) func(*model.TraceResult, *dns.Msg, model.RouteInfo) {
	return func(out *model.TraceResult, msg *dns.Msg, via model.RouteInfo) {
		result, checked, _, retry, chain := dnsserver.CheckTraced(ctx, v, a.engine, a.engine.TraceExcluding, q, msg, via)
		out.Retry, out.Chain = retry, chain
		out.Verdict, out.AD = result.Verdict, result.Verdict == model.VerdictSecure
		if checked != nil {
			// The retry may have answered differently from the first route.
			out.Rcode, out.EDE = dns.RcodeToString[checked.Rcode], model.EDECodes(checked)
		}
		switch result.Verdict {
		case model.VerdictBogus:
			out.Rcode, out.Answer, out.EDE = dns.RcodeToString[dns.RcodeServerFailure], []string{}, []uint16{result.EDE}
			out.Error = "DNSSEC validation failed: " + result.Reason
		case "":
		default:
			out.Answer = []string{}
			for _, rr := range checked.Answer {
				if t := rr.Header().Rrtype; do || t != dns.TypeRRSIG || msg.Question[0].Qtype == t {
					out.Answer = append(out.Answer, rr.String())
				}
			}
		}
	}
}
