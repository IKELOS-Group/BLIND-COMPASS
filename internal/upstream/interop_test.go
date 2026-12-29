//go:build interop

package upstream

// Live interoperability against a handful of public relay and resolver pairs
// from the embedded lists. Never part of a normal run:
//
//	go test -tags interop -run Interop -v ./internal/upstream
//
// It sends a few dozen packets from this host's own address, with generic names
// only. BC_INTEROP_PAIRS="relay|resolver,..." chooses other pairs.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

const maxInteropPairs = 6

// hostDialer is test-only: it goes out over the host network, with no tunnel.
type hostDialer struct{}

func (hostDialer) Info() model.TunnelInfo { return model.TunnelInfo{ID: "host", Direct: true} }
func (hostDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func interopPairs(t *testing.T, e *Engine) (out [][2]*server) {
	byName := func(set []*server, name string) *server {
		i := slices.IndexFunc(set, func(s *server) bool { return s.name == name })
		if i < 0 {
			t.Fatalf("unknown server %q", name)
		}
		return set[i]
	}
	if env := os.Getenv("BC_INTEROP_PAIRS"); env != "" {
		for _, p := range strings.Split(env, ",") {
			relay, resolver, _ := strings.Cut(p, "|")
			out = append(out, [2]*server{byName(e.relays, relay), byName(e.resolvers, resolver)})
		}
		return out[:min(len(out), maxInteropPairs)]
	}
	// Operators, not names: one server each, so the pairs are unlike.
	for _, p := range [][2]string{
		{"cryptostorm", "quad9"},
		{"tiarap", "nwps.fi"}, // publishes a post-quantum certificate
		{"frank-denis", "cryptostorm"},
		{"dnscry.pt", "frank-denis"},
		{"tidepeers", "dnscry.pt"},
		{"sh2o", "dnscrypt.ca"},
	} {
		relay := slices.IndexFunc(e.relays, func(s *server) bool { return s.operator == p[0] })
		resolver := slices.IndexFunc(e.resolvers, func(s *server) bool { return s.operator == p[1] })
		if relay >= 0 && resolver >= 0 {
			out = append(out, [2]*server{e.relays[relay], e.resolvers[resolver]})
		}
	}
	return out
}

// offered describes the certificates in a response: es-version and size.
func offered(r *dns.Msg) string {
	var s []string
	for _, rr := range r.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			if b := txtBytes(txt.Txt); len(b) > 6 {
				s = append(s, fmt.Sprintf("es%d/%dB", binary.BigEndian.Uint16(b[4:]), len(b)))
			}
		}
	}
	slices.Sort(s)
	return strings.Join(s, " ")
}

func TestInterop(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := hostDialer{}
	p := policy{threeHop: true}
	ok := 0
	for _, pair := range interopPairs(t, e) {
		relay, resolver := pair[0], pair[1]
		t.Logf("== %s (%s) -> %s (%s)", relay.name, relay.operator, resolver.name, resolver.operator)
		if p.allows(d.Info(), &route{relay: relay, resolver: resolver}, false) != nil {
			t.Logf("   refused by policy")
			continue
		}
		route, err := newPath(relay, resolver)
		if err != nil {
			t.Logf("   %v", err)
			continue
		}
		var c *cert
		for _, network := range []string{"udp", "tcp"} {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			began := time.Now()
			r, err := certResponse(ctx, d, route, resolver.stamp, network)
			cancel()
			if err != nil {
				t.Logf("   cert %s: FAIL %v", network, err)
				continue
			}
			got, err := selectCert(r, resolver.stamp.PublicKey)
			if err != nil {
				t.Logf("   cert %s: FAIL %v (offered %s)", network, err, offered(r))
				continue
			}
			t.Logf("   cert %s: ok %d ms, offered %s, using es%d", network, time.Since(began).Milliseconds(), offered(r), got.es)
			c = got
		}
		if c == nil {
			continue
		}
		good := true
		for _, network := range []string{"udp", "tcp"} {
			for _, name := range []string{"example.com", "internetsociety.org"} {
				q := new(dns.Msg)
				q.SetQuestion(dns.Fqdn(name), dns.TypeA)
				q.AuthenticatedData = true
				out, err := prepare(q)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				began := time.Now()
				r, err := exchangeDNSCrypt(ctx, d, route, c, out, network)
				cancel()
				if err != nil {
					good = false
					t.Logf("   es%d %s %-19s FAIL %v", c.es, network, name, err)
					continue
				}
				t.Logf("   es%d %s %-19s %s answers=%d AD=%v %d ms", c.es, network, name,
					dns.RcodeToString[r.Rcode], len(r.Answer), r.AuthenticatedData, time.Since(began).Milliseconds())
			}
		}
		if good {
			ok++
		}
	}
	if ok == 0 {
		t.Error("no pair interoperated")
	}
}

type paddingProbeCase struct {
	Label string
	Name  string
	Qtype uint16
}

var paddingProbeCases = []paddingProbeCase{
	{Label: "small", Name: "internetsociety.org.", Qtype: dns.TypeA},
	{Label: "1.2KB", Name: "org.", Qtype: dns.TypeDNSKEY},
	{Label: "1.4KB", Name: ".", Qtype: dns.TypeDNSKEY},
	{Label: ">3KB", Name: "zendesk.com.", Qtype: dns.TypeTXT},
	{Label: ">4KB", Name: "epicgames.com.", Qtype: dns.TypeTXT},
}

type paddingQueryResult struct {
	Relay         string  `json:"relay"`
	RelayOp       string  `json:"relay_op"`
	Resolver      string  `json:"resolver"`
	ResolverOp    string  `json:"resolver_op"`
	CertES        uint16  `json:"cert_es"`
	Mode          string  `json:"mode"`
	UDPPadTarget  int     `json:"udp_pad_target"`
	TCPPadTarget  int     `json:"tcp_pad_target"`
	Label         string  `json:"label"`
	Qname         string  `json:"qname"`
	Qtype         string  `json:"qtype"`
	UDPQueryBytes int     `json:"udp_query_bytes"`
	UDPEncBytes   int     `json:"udp_enc_bytes"`
	UDPDNSBytes   int     `json:"udp_dns_bytes"`
	UDPTC         bool    `json:"udp_tc"`
	UDPRcode      string  `json:"udp_rcode,omitempty"`
	UDPAnswers    int     `json:"udp_answers"`
	UDPRTTMS      float64 `json:"udp_rtt_ms"`
	UDPErr        string  `json:"udp_err,omitempty"`
	UDPErrKind    string  `json:"udp_err_kind,omitempty"`
	UsedTCP       bool    `json:"used_tcp"`
	DiagTCPOnly   bool    `json:"diag_tcp_only,omitempty"`
	TCPQueryBytes int     `json:"tcp_query_bytes,omitempty"`
	TCPEncBytes   int     `json:"tcp_enc_bytes,omitempty"`
	TCPDNSBytes   int     `json:"tcp_dns_bytes,omitempty"`
	TCPTC         bool    `json:"tcp_tc,omitempty"`
	TCPRcode      string  `json:"tcp_rcode,omitempty"`
	TCPAnswers    int     `json:"tcp_answers,omitempty"`
	TCPRTTMS      float64 `json:"tcp_rtt_ms,omitempty"`
	TCPErr        string  `json:"tcp_err,omitempty"`
	TCPErrKind    string  `json:"tcp_err_kind,omitempty"`
	FinalOK       bool    `json:"final_ok"`
	FinalProto    string  `json:"final_proto,omitempty"`
	FinalDNSBytes int     `json:"final_dns_bytes,omitempty"`
	FinalRcode    string  `json:"final_rcode,omitempty"`
	FailMode      string  `json:"fail_mode,omitempty"`
}

func classifyNetErr(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection reset"):
		return "reset"
	case strings.Contains(s, "connection refused"):
		return "refused"
	case strings.Contains(s, "truncated"):
		return "truncated"
	case strings.Contains(s, "padding"):
		return "bad_padding"
	case strings.Contains(s, "magic") || strings.Contains(s, "nonce") || strings.Contains(s, "authentication"):
		return "decrypt"
	case strings.Contains(s, "unpack"):
		return "unpack"
	default:
		return "other"
	}
}

func paddingMatrixPairs(t *testing.T, e *Engine) (out [][2]*server) {
	byName := func(set []*server, name string) *server {
		i := slices.IndexFunc(set, func(s *server) bool { return s.name == name })
		if i < 0 {
			t.Fatalf("unknown curated server %q", name)
		}
		return set[i]
	}
	if env := os.Getenv("BC_INTEROP_PAIRS"); env != "" {
		for _, p := range strings.Split(env, ",") {
			relay, resolver, _ := strings.Cut(strings.TrimSpace(p), "|")
			out = append(out, [2]*server{byName(e.relays, relay), byName(e.resolvers, resolver)})
		}
		return out
	}
	// Core 4 relay operators (cryptostorm, dnscry.pt, frank-denis, junkurihara)
	// x 4 resolver operators (quad9, nwps.fi, cryptostorm, dnscry.pt), skipping
	// same-operator pairs, plus 3 extra operator pairs (tiarap, dnscrypt.ca,
	// ksol.io PQ, jlongua). Multi-server operators rotate servers per pair to
	// keep per-server query counts gentle.
	names := [][2]string{
		{"anon-cs-dc", "quad9-dnscrypt-ip4-nofilter-pri"},
		{"anon-cs-nyc", "nwps.fi"},
		{"anon-cs-nl", "dnscry.pt-amsterdam-ipv4"},

		{"dnscry.pt-anon-chicago-ipv4", "quad9-dnscrypt-ip4-nofilter-pri"},
		{"dnscry.pt-anon-newyork-ipv4", "nwps.fi"},
		{"dnscry.pt-anon-dallas-ipv4", "cs-dc"},

		{"anon-scaleway", "quad9-dnscrypt-ip4-nofilter-pri"},
		{"anon-scaleway", "nwps.fi"},
		{"anon-scaleway", "cs-nyc"},
		{"anon-scaleway", "dnscry.pt-newyork-ipv4"},

		{"anon-saldns01-conoha-ipv4", "quad9-dnscrypt-ip4-nofilter-pri"},
		{"anon-saldns01-conoha-ipv4", "nwps.fi"},
		{"anon-saldns01-conoha-ipv4", "cs-nl"},
		{"anon-saldns01-conoha-ipv4", "dnscry.pt-dallas-ipv4"},

		{"anon-tiarap", "dnscrypt.ca-ipv4"},
		{"anon-cs-austria", "ksol.io-ns2-dnscrypt-ipv4"},
		{"dnscry.pt-anon-amsterdam-ipv4", "plan9dns-nj"},
	}
	for _, p := range names {
		out = append(out, [2]*server{byName(e.relays, p[0]), byName(e.resolvers, p[1])})
	}
	return out
}

func runSinglePaddingProbe(ctx context.Context, d model.TunnelDialer, p path, c *cert, tc paddingProbeCase) paddingQueryResult {
	res := paddingQueryResult{
		CertES: c.es,
		Label:  tc.Label,
		Qname:  tc.Name,
		Qtype:  dns.TypeToString[tc.Qtype],
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(tc.Name), tc.Qtype)
	q.RecursionDesired = true
	q.AuthenticatedData = true
	q.CheckingDisabled = true
	q.SetEdns0(udpPayloadSize, true)
	out, err := prepare(q)
	if err != nil {
		res.UDPErr = err.Error()
		res.FailMode = "prepare"
		return res
	}
	wire, err := out.Pack()
	if err != nil {
		res.UDPErr = err.Error()
		res.FailMode = "pack"
		return res
	}

	doOne := func(network string) (qBytes, encBytes, dnsBytes int, r *dns.Msg, rtt time.Duration, err error) {
		s, err := sealQuery(c, wire, network, p.header != nil, d.Info().MTU)
		if err != nil {
			return 0, 0, 0, nil, 0, err
		}
		qBytes = len(s.packet)
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		began := time.Now()
		b, err := p.roundTrip(cctx, d, network, s.packet)
		rtt = time.Since(began)
		cancel()
		if err != nil {
			return qBytes, 0, 0, nil, rtt, err
		}
		encBytes = len(b)
		plain, err := s.open(b)
		if err != nil {
			return qBytes, encBytes, 0, nil, rtt, err
		}
		dnsBytes = len(plain)
		msg := new(dns.Msg)
		if err := msg.Unpack(plain); err != nil {
			return qBytes, encBytes, dnsBytes, nil, rtt, fmt.Errorf("unpack response: %w", err)
		}
		if err := checkReply(out, msg); err != nil {
			return qBytes, encBytes, dnsBytes, msg, rtt, err
		}
		return qBytes, encBytes, dnsBytes, msg, rtt, nil
	}

	qb, eb, db, ur, urtt, uerr := doOne("udp")
	res.UDPQueryBytes = qb
	res.UDPEncBytes = eb
	res.UDPDNSBytes = db
	res.UDPRTTMS = float64(urtt.Microseconds()) / 1000.0
	if uerr != nil {
		res.UDPErr = uerr.Error()
		res.UDPErrKind = classifyNetErr(uerr)
		res.FailMode = "udp_" + res.UDPErrKind
		// Diagnostic TCP probe to distinguish UDP-only drops from broken pairs.
		time.Sleep(100 * time.Millisecond)
		res.DiagTCPOnly = true
		tqb, teb, tdb, tr, trtt, terr := doOne("tcp")
		res.TCPQueryBytes = tqb
		res.TCPEncBytes = teb
		res.TCPDNSBytes = tdb
		res.TCPRTTMS = float64(trtt.Microseconds()) / 1000.0
		if terr != nil {
			res.TCPErr = terr.Error()
			res.TCPErrKind = classifyNetErr(terr)
		} else {
			res.TCPTC = tr.Truncated
			res.TCPRcode = dns.RcodeToString[tr.Rcode]
			res.TCPAnswers = len(tr.Answer)
		}
		return res
	}
	res.UDPTC = ur.Truncated
	res.UDPRcode = dns.RcodeToString[ur.Rcode]
	res.UDPAnswers = len(ur.Answer)
	if !ur.Truncated {
		res.FinalOK = ur.Rcode == dns.RcodeSuccess
		res.FinalProto = "udp"
		res.FinalDNSBytes = db
		res.FinalRcode = res.UDPRcode
		if !res.FinalOK {
			res.FailMode = "rcode_" + strings.ToLower(res.UDPRcode)
		}
		return res
	}

	// UDP returned TC=1: follow exchangeDNSCrypt's exact TCP fallback.
	res.UsedTCP = true
	tqb, teb, tdb, tr, trtt, terr := doOne("tcp")
	res.TCPQueryBytes = tqb
	res.TCPEncBytes = teb
	res.TCPDNSBytes = tdb
	res.TCPRTTMS = float64(trtt.Microseconds()) / 1000.0
	if terr != nil {
		res.TCPErr = terr.Error()
		res.TCPErrKind = classifyNetErr(terr)
		res.FailMode = "tcp_" + res.TCPErrKind
		return res
	}
	res.TCPTC = tr.Truncated
	res.TCPRcode = dns.RcodeToString[tr.Rcode]
	res.TCPAnswers = len(tr.Answer)
	if tr.Truncated {
		res.FailMode = "tcp_truncated"
		res.FinalRcode = res.TCPRcode
		res.FinalDNSBytes = tdb
		return res
	}
	res.FinalOK = tr.Rcode == dns.RcodeSuccess
	res.FinalProto = "tcp"
	res.FinalDNSBytes = tdb
	res.FinalRcode = res.TCPRcode
	if !res.FinalOK {
		res.FailMode = "rcode_" + strings.ToLower(res.TCPRcode)
	}
	return res
}

func TestInteropPaddingMatrix(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	defer func() {
		testUDPQuery = 0
		testRelayedTCPQuery = 0
	}()

	d := hostDialer{}
	pol := policy{threeHop: true}

	modes := []struct {
		name string
		udp  int
		tcp  int
	}{
		{name: "new", udp: 0, tcp: 0},
		{name: "old", udp: 512, tcp: 4096},
	}

	var results []paddingQueryResult
	pairs := paddingMatrixPairs(t, e)
	for _, pair := range pairs {
		relay, resolver := pair[0], pair[1]
		t.Logf("== %s (%s) -> %s (%s)", relay.name, relay.operator, resolver.name, resolver.operator)
		if err := pol.allows(d.Info(), &route{relay: relay, resolver: resolver}, false); err != nil {
			t.Logf("   SKIP policy: %v", err)
			continue
		}
		p, err := newPath(relay, resolver)
		if err != nil {
			t.Logf("   SKIP path: %v", err)
			continue
		}
		cctx, ccancel := context.WithTimeout(t.Context(), 8*time.Second)
		c, err := fetchCert(cctx, d, p, resolver.stamp)
		ccancel()
		if err != nil {
			t.Logf("   CERT FAIL: %v", err)
			continue
		}
		t.Logf("   cert ok: es%d serial=%d", c.es, c.serial)

		for _, mode := range modes {
			testUDPQuery = mode.udp
			testRelayedTCPQuery = mode.tcp
			effUDP, effTCP := udpQuery, relayedTCPQuery
			if mode.udp > 0 {
				effUDP = mode.udp
			}
			if mode.tcp > 0 {
				effTCP = mode.tcp
			}
			for _, tc := range paddingProbeCases {
				res := runSinglePaddingProbe(t.Context(), d, p, c, tc)
				res.Relay = relay.name
				res.RelayOp = relay.operator
				res.Resolver = resolver.name
				res.ResolverOp = resolver.operator
				res.Mode = mode.name
				res.UDPPadTarget = effUDP
				res.TCPPadTarget = effTCP
				results = append(results, res)

				if res.FinalOK {
					t.Logf("   [%s %d/%d] %-5s ok via %-3s dns=%4dB (udpQ=%d udpDNS=%d TC=%v %.0fms | tcpQ=%d tcpDNS=%d TC=%v %.0fms)",
						mode.name, effUDP, effTCP, tc.Label, res.FinalProto, res.FinalDNSBytes,
						res.UDPQueryBytes, res.UDPDNSBytes, res.UDPTC, res.UDPRTTMS,
						res.TCPQueryBytes, res.TCPDNSBytes, res.TCPTC, res.TCPRTTMS)
				} else {
					t.Logf("   [%s %d/%d] %-5s FAIL %-14s (udpQ=%d udpDNS=%d TC=%v err=%q | tcpQ=%d tcpDNS=%d TC=%v rcode=%s err=%q diag=%v)",
						mode.name, effUDP, effTCP, tc.Label, res.FailMode,
						res.UDPQueryBytes, res.UDPDNSBytes, res.UDPTC, res.UDPErrKind,
						res.TCPQueryBytes, res.TCPDNSBytes, res.TCPTC, res.TCPRcode, res.TCPErrKind, res.DiagTCPOnly)
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	}

	if outPath := os.Getenv("BC_INTEROP_OUT"); outPath != "" {
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatalf("marshal results: %v", err)
		}
		if err := os.WriteFile(outPath, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
		t.Logf("wrote %d probe results to %s", len(results), outPath)
	}
}

// hostDirectLease wraps hostDialer as an EgressLease with a realistic tunnel MTU.
type hostDirectLease struct {
	info model.TunnelInfo
}

func (h hostDirectLease) Info() model.TunnelInfo { return h.info }
func (h hostDirectLease) Release()               {}
func (h hostDirectLease) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

type hostEgress struct{ lease hostDirectLease }

func (e hostEgress) Acquire(context.Context) (model.EgressLease, error) { return e.lease, nil }
func (e hostEgress) AcquireTunnel(_ context.Context, id string) (model.EgressLease, error) {
	if id != e.lease.info.ID {
		return nil, model.ErrNoEgress
	}
	return e.lease, nil
}
func (e hostEgress) Status() model.EgressStatus      { return model.EgressStatus{} }
func (e hostEgress) RotateNow(context.Context) error { return nil }

type validationBenchResult struct {
	Transport   string  `json:"transport"`
	Route       string  `json:"route"`
	Pass        string  `json:"pass"` // "cold" or "warm"
	Case        string  `json:"case"`
	Qname       string  `json:"qname"`
	Want        string  `json:"want"`
	Got         string  `json:"got"`
	EDE         uint16  `json:"ede,omitempty"`
	Transient   bool    `json:"transient,omitempty"`
	Reason      string  `json:"reason,omitempty"`
	Rcode       string  `json:"rcode,omitempty"`
	Fetches     int     `json:"fetches"`
	QueryMS     float64 `json:"query_ms"`
	ValidateMS  float64 `json:"validate_ms"`
	TotalMS     float64 `json:"total_ms"`
	Error       string  `json:"error,omitempty"`
}

func TestInteropDNSSECValidation(t *testing.T) {
	randLabel := func(suffix string) string {
		var b [6]byte
		rand.Read(b[:])
		return "nx-" + hex.EncodeToString(b[:]) + "." + suffix
	}
	cases := []struct {
		label string
		name  string
		want  dnssec.Status
	}{
		{label: "signed", name: "internetsociety.org.", want: dnssec.Secure},
		{label: "signed-2", name: "ietf.org.", want: dnssec.Secure},
		{label: "bogus-1", name: "dnssec-failed.org.", want: dnssec.Bogus},
		{label: "bogus-2", name: "sigfail.verteiltesysteme.net.", want: dnssec.Bogus},
		{label: "unsigned", name: "google.com.", want: dnssec.Insecure},
		// .cz uses NSEC (no opt-out), so NXDOMAIN directly under .cz validates Secure;
		// .org uses NSEC3 opt-out (RFC 5155 §9.2), so NXDOMAIN under .org validates Insecure.
		{label: "nxdomain-tld", name: randLabel("cz."), want: dnssec.Secure},
		{label: "nxdomain-optout", name: randLabel("org."), want: dnssec.Insecure},
		{label: "nxdomain-zone", name: randLabel("ietf.org."), want: dnssec.Secure},
	}

	var allResults []validationBenchResult

	// 1. Relayed DNSCrypt through real Engine + Resolve + ResolveOn.
	t.Run("relayed-dnscrypt-engine", func(t *testing.T) {
		base, err := New(Options{})
		if err != nil {
			t.Fatal(err)
		}
		findServer := func(set []*server, name string) model.HopStamp {
			i := slices.IndexFunc(set, func(s *server) bool { return s.name == name })
			if i < 0 {
				t.Fatalf("missing curated server %q", name)
			}
			s := set[i]
			raw := findRawStamp(t, s.name)
			return model.HopStamp{Name: s.name, Operator: s.operator, Jurisdiction: s.jurisdiction, Stamp: raw}
		}
		relays := []model.HopStamp{
			findServer(base.relays, "anon-cs-dc"),
			findServer(base.relays, "anon-scaleway"),
		}
		resolvers := []model.HopStamp{
			findServer(base.resolvers, "dnscry.pt-newyork-ipv4"),
			findServer(base.resolvers, "nwps.fi"),
		}
		base.Close()

		lease := hostDirectLease{info: model.TunnelInfo{ID: "host", Name: "host", Direct: true, MTU: 1420}}
		e, err := New(Options{
			Egress:       hostEgress{lease: lease},
			AdmitTimeout: 30 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		err = e.Configure(model.UpstreamConfig{
			Hops:          model.ThreeHop,
			Exclusive:     true,
			Protocols:     []string{"dnscrypt"},
			PoolSize:      2,
			MaxRTTMillis:  2500,
			RetryAfter:    model.Duration(2 * time.Second),
			RequireDNSSEC: true,
			Relays:        relays,
			Resolvers:     resolvers,
		})
		if err != nil {
			t.Fatal(err)
		}
		vctx, vcancel := context.WithTimeout(t.Context(), 30*time.Second)
		err = e.VerifyTunnel(vctx, lease)
		vcancel()
		if err != nil {
			t.Fatalf("VerifyTunnel failed: %v (status: %+v)", err, e.Status().Routes)
		}
		t.Logf("Admitted routes via Engine:")
		for _, rs := range e.Status().Routes {
			t.Logf("  state=%s %s (%s) -> %s (%s) rtt=%.1fms", rs.State, rs.Relay, rs.RelayOperator, rs.Resolver, rs.ResolverOperator, rs.EWMAMillis)
		}

		v := dnssec.New(dnssec.Options{})
		for _, pass := range []string{"cold", "warm"} {
			for _, tc := range cases {
				q := new(dns.Msg).SetQuestion(tc.name, dns.TypeA)
				q.RecursionDesired = true
				q.AuthenticatedData = true
				q.CheckingDisabled = true
				q.SetEdns0(udpPayloadSize, true)

				qctx, qcancel := context.WithTimeout(t.Context(), 15*time.Second)
				totalStart := time.Now()
				msg, via, err := e.Resolve(qctx, q)
				queryDur := time.Since(totalStart)
				if err != nil {
					qcancel()
					t.Errorf("[%s] %s Resolve failed: %v", pass, tc.name, err)
					allResults = append(allResults, validationBenchResult{
						Transport: "dnscrypt-engine", Pass: pass, Case: tc.label, Qname: tc.name,
						Want: tc.want.String(), Error: err.Error(),
					})
					continue
				}
				var mu sync.Mutex
				fetches := 0
				fetchFn := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
					mu.Lock()
					fetches++
					mu.Unlock()
					cq := new(dns.Msg).SetQuestion(name, qtype)
					cq.RecursionDesired = true
					cq.AuthenticatedData = true
					cq.CheckingDisabled = true
					cq.SetEdns0(udpPayloadSize, true)
					return e.ResolveOn(ctx, cq, via)
				}
				valStart := time.Now()
				res := v.Validate(qctx, q.Question[0], msg, fetchFn)
				valDur := time.Since(valStart)
				totalDur := time.Since(totalStart)
				qcancel()

				routeLabel := via.Relay + "->" + via.Resolver
				row := validationBenchResult{
					Transport:  "dnscrypt-engine",
					Route:      routeLabel,
					Pass:       pass,
					Case:       tc.label,
					Qname:      tc.name,
					Want:       tc.want.String(),
					Got:        res.Status.String(),
					EDE:        res.EDE,
					Transient:  res.Transient,
					Reason:     res.Reason,
					Rcode:      dns.RcodeToString[msg.Rcode],
					Fetches:    fetches,
					QueryMS:    float64(queryDur.Microseconds()) / 1000.0,
					ValidateMS: float64(valDur.Microseconds()) / 1000.0,
					TotalMS:    float64(totalDur.Microseconds()) / 1000.0,
				}
				allResults = append(allResults, row)
				t.Logf("[dnscrypt %-4s] %-13s %-34s want=%-8s got=%-8s ede=%d trans=%v fetches=%d q=%.0fms val=%.0fms tot=%.0fms route=%s (%s)",
					pass, tc.label, tc.name, tc.want, res.Status, res.EDE, res.Transient, fetches,
					row.QueryMS, row.ValidateMS, row.TotalMS, routeLabel, res.Reason)
				if res.Status != tc.want || res.Transient {
					t.Errorf("[dnscrypt %s] %s: got %v (transient=%v, ede=%d, reason=%q), want %v",
						pass, tc.name, res.Status, res.Transient, res.EDE, res.Reason, tc.want)
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	})

	// 2. Relayed ODoH through the ODoH client path (Engine suspends ODoH on direct egress).
	t.Run("relayed-odoh-client", func(t *testing.T) {
		relaysData, relaysSig, err := readSignedListFile("", listODoHRelays)
		if err != nil {
			t.Fatal(err)
		}
		relaysList, err := verifyList(listPublicKey, listODoHRelays, relaysData, relaysSig)
		if err != nil {
			t.Fatal(err)
		}
		serversData, serversSig, err := readSignedListFile("", listODoHServers)
		if err != nil {
			t.Fatal(err)
		}
		serversList, err := verifyList(listPublicKey, listODoHServers, serversData, serversSig)
		if err != nil {
			t.Fatal(err)
		}

		// Try preferred curated ODoH relay/target pairs (different operators).
		odohPairs := [][2]string{
			{"odohrelay-crypto-sx", "odoh-cloudflare"},
			{"odohrelay-numa", "dnscry.pt-odoh-frankfurt"},
		}
		d := hostDialer{}
		resolver := vetResolver() // uses 1.1.1.1:53 to avoid local sinkhole

		ran := 0
		for _, pair := range odohPairs {
			relayName, targetName := pair[0], pair[1]
			rStamps := eligibleStamps(relaysList.entries[relayName], StampODoHRelay)
			tStamps := eligibleStamps(serversList.entries[targetName], StampODoHTarget)
			if len(rStamps) == 0 || len(tStamps) == 0 {
				t.Logf("skip %s -> %s: missing stamp", relayName, targetName)
				continue
			}
			rStamp, tStamp := rStamps[0], tStamps[0]

			rctx, rcancel := context.WithTimeout(t.Context(), 5*time.Second)
			rAddrs, _, _, err := resolveHostAddrs(rctx, resolver, rStamp)
			rcancel()
			if err != nil {
				t.Logf("skip %s -> %s: resolve relay: %v", relayName, targetName, err)
				continue
			}
			tctx, tcancel := context.WithTimeout(t.Context(), 5*time.Second)
			tAddrs, _, _, err := resolveHostAddrs(tctx, resolver, tStamp)
			tcancel()
			if err != nil {
				t.Logf("skip %s -> %s: resolve target: %v", relayName, targetName, err)
				continue
			}

			tHost, tPort := hostPort(tStamp.Host)
			wkHop := httpsHop{host: tHost, port: tPort, addrs: tAddrs, path: odohWellKnown, hashes: tStamp.Hashes}
			kctx, kcancel := context.WithTimeout(t.Context(), odohFetchTimeout)
			rawCfg, err := wkHop.get(kctx, d, nil)
			kcancel()
			if err != nil {
				t.Logf("skip %s -> %s: fetch odohconfigs: %v", relayName, targetName, err)
				continue
			}
			cfg, err := parseODoHConfigs(rawCfg)
			if err != nil {
				t.Logf("skip %s -> %s: parse odohconfigs: %v", relayName, targetName, err)
				continue
			}

			rHost, rPort := hostPort(rStamp.Host)
			relayHop := httpsHop{host: rHost, port: rPort, addrs: rAddrs, path: rStamp.Path, hashes: rStamp.Hashes}
			rc := newRelayClientForVet(d, relayHop)
			wctx, wcancel := context.WithTimeout(t.Context(), 5*time.Second)
			err = rc.warm(wctx)
			wcancel()
			if err != nil {
				rc.cancel()
				rc.close()
				t.Logf("skip %s -> %s: warm relay: %v", relayName, targetName, err)
				continue
			}

			ran++
			routeLabel := relayName + "->" + targetName
			t.Logf("Validating over ODoH route %s (suite=%s)", routeLabel, formatSuite(cfg))
			doODoH := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
				q := new(dns.Msg).SetQuestion(name, qtype)
				q.RecursionDesired = true
				q.AuthenticatedData = true
				q.CheckingDisabled = true
				q.SetEdns0(udpPayloadSize, true)
				prepared, err := prepare(q)
				if err != nil {
					return nil, err
				}
				return exchangeODoH(ctx, rc, tStamp, cfg, prepared)
			}

			v := dnssec.New(dnssec.Options{})
			for _, pass := range []string{"cold", "warm"} {
				for _, tc := range cases {
					qctx, qcancel := context.WithTimeout(t.Context(), 15*time.Second)
					totalStart := time.Now()
					msg, err := doODoH(qctx, tc.name, dns.TypeA)
					queryDur := time.Since(totalStart)
					if err != nil {
						qcancel()
						t.Errorf("[odoh %s %s] %s query failed: %v", routeLabel, pass, tc.name, err)
						allResults = append(allResults, validationBenchResult{
							Transport: "odoh-client", Route: routeLabel, Pass: pass, Case: tc.label, Qname: tc.name,
							Want: tc.want.String(), Error: err.Error(),
						})
						continue
					}
					var mu sync.Mutex
					fetches := 0
					fetchFn := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
						mu.Lock()
						fetches++
						mu.Unlock()
						return doODoH(ctx, name, qtype)
					}
					valStart := time.Now()
					res := v.Validate(qctx, dns.Question{Name: tc.name, Qtype: dns.TypeA, Qclass: dns.ClassINET}, msg, fetchFn)
					valDur := time.Since(valStart)
					totalDur := time.Since(totalStart)
					qcancel()

					row := validationBenchResult{
						Transport:  "odoh-client",
						Route:      routeLabel,
						Pass:       pass,
						Case:       tc.label,
						Qname:      tc.name,
						Want:       tc.want.String(),
						Got:        res.Status.String(),
						EDE:        res.EDE,
						Transient:  res.Transient,
						Reason:     res.Reason,
						Rcode:      dns.RcodeToString[msg.Rcode],
						Fetches:    fetches,
						QueryMS:    float64(queryDur.Microseconds()) / 1000.0,
						ValidateMS: float64(valDur.Microseconds()) / 1000.0,
						TotalMS:    float64(totalDur.Microseconds()) / 1000.0,
					}
					allResults = append(allResults, row)
					t.Logf("[odoh %-4s] %-13s %-34s want=%-8s got=%-8s ede=%d trans=%v fetches=%d q=%.0fms val=%.0fms tot=%.0fms route=%s (%s)",
						pass, tc.label, tc.name, tc.want, res.Status, res.EDE, res.Transient, fetches,
						row.QueryMS, row.ValidateMS, row.TotalMS, routeLabel, res.Reason)
					if res.Status != tc.want || res.Transient {
						t.Errorf("[odoh %s %s] %s: got %v (transient=%v, ede=%d, reason=%q), want %v",
							routeLabel, pass, tc.name, res.Status, res.Transient, res.EDE, res.Reason, tc.want)
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			rc.cancel()
			rc.close()
		}
		if ran == 0 {
			t.Fatal("no ODoH route was usable")
		}
	})

	if outPath := os.Getenv("BC_VALIDATION_OUT"); outPath != "" {
		b, err := json.MarshalIndent(allResults, "", "  ")
		if err != nil {
			t.Fatalf("marshal validation results: %v", err)
		}
		if err := os.WriteFile(outPath, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
		t.Logf("wrote %d validation results to %s", len(allResults), outPath)
	}
}

func findRawStamp(t *testing.T, name string) string {
	t.Helper()
	for _, listFile := range []string{listRelays, listResolvers} {
		data, err := bootstrapFS.ReadFile("bootstrap/" + listFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range parseListEntries(data) {
			if entry.Name == name && len(entry.RawStamps) > 0 {
				return entry.RawStamps[0]
			}
		}
	}
	t.Fatalf("raw stamp not found for %q", name)
	return ""
}
