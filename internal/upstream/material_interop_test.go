//go:build interop

package upstream

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
)

// The names admission probes by default must still validate on the live
// Internet, or no route would be admitted at all.
func TestInteropAdmissionProbeNames(t *testing.T) {
	var o Options
	o.setDefaults()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	fetch := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		q.CheckingDisabled = true
		q.SetEdns0(4096, true)
		m, _, err := (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, q, "1.1.1.1:53")
		return m, err
	}
	v := dnssec.New(dnssec.Options{})
	for _, p := range (&Engine{opts: o}).admissionProbes(true) {
		if p.kind == probePlain {
			continue
		}
		m, err := fetch(ctx, p.name, p.qtype)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		res := v.Validate(ctx, m.Question[0], m, fetch)
		t.Logf("%s: %s, %d bytes %s", p, res.Status, m.Len(), res.Reason)
		if res.Status != dnssec.Secure {
			t.Errorf("%s is %s: %s", p, res.Status, res.Reason)
		}
	}
}
