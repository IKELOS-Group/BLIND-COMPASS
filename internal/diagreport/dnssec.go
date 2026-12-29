package diagreport

import (
	"context"
	"fmt"

	"blind-compass/internal/model"
)

var (
	dnssecGoodNames  = []string{"internetsociety.org", "sigok.verteiltesysteme.net"}
	dnssecBogusNames = []string{"dnssec-failed.org", "sigfail.verteiltesysteme.net"}
)

const dnssecBogusAttempts = 6

func TestDNSSEC(ctx context.Context, lookup func(context.Context, string) model.QueryEvent) model.DNSSECTestResult {
	result := model.DNSSECTestResult{Attempts: []model.DNSSECAttempt{}}
	var replied, unexpected int
	for _, group := range []struct {
		names []string
		rcode string
		count int
	}{
		{dnssecGoodNames, "NOERROR", 1},
		{dnssecBogusNames, "SERVFAIL", dnssecBogusAttempts},
	} {
		for _, name := range group.names {
			for i := 0; i < group.count && ctx.Err() == nil; i++ {
				event := lookup(ctx, name)
				result.Attempts = append(result.Attempts, model.DNSSECAttempt{
					Name: name, ExpectedRcode: group.rcode, Rcode: event.Rcode,
					AD: event.AD, EDE: event.EDE, Route: event.Route, Error: event.Error,
					Verdict: event.Verdict,
				})
				// The pipeline can synthesize SERVFAIL when no resolver replied.
				if event.Route == nil {
					continue
				}
				replied++
				if event.Rcode != group.rcode {
					unexpected++
					if group.rcode == "SERVFAIL" && event.Rcode == "NOERROR" {
						result.Leaked++
					}
				}
			}
		}
	}

	total := len(dnssecGoodNames) + len(dnssecBogusNames)*dnssecBogusAttempts
	switch {
	case replied == 0:
		result.Status = "could_not_run"
		result.Summary = "DNSSEC check could not run. No upstream replies reached the test."
	case unexpected > 0:
		result.Status = "bad"
		result.Summary = fmt.Sprintf("%d of %d planned DNSSEC lookups returned an unexpected response. %d bogus attempts leaked.", unexpected, total, result.Leaked)
	case replied < total:
		result.Status = "incomplete"
		result.Summary = fmt.Sprintf("%d of %d planned DNSSEC lookups received upstream replies. %d bogus attempts leaked.", replied, total, result.Leaked)
	default:
		result.Status = "ok"
		result.Summary = "Signed names resolved and all bogus attempts returned SERVFAIL. 0 bogus attempts leaked."
	}
	return result
}

func dnssecHealth(result *model.DNSSECTestResult) model.HealthCheck {
	check := model.HealthCheck{
		ID: model.CheckDNSSEC, Title: "DNSSEC", Status: "warn",
		Summary: "DNSSEC check could not run.",
	}
	if result != nil {
		check.Summary = result.Summary
		switch result.Status {
		case "ok":
			check.Status = "ok"
		case "bad":
			check.Status = "bad"
			check.Remediation = "Review the routes and DNSSEC settings of the upstream resolvers."
		}
	}
	return check
}
