package tlsmanager

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

func newProvider(opts Options, cfg *model.ACMEConfig) (dnsProvider, error) {
	var required, optional []string
	switch cfg.Provider {
	case "cloudflare":
		required, optional = []string{"CF_API_TOKEN"}, []string{"CF_ZONE_ID"}
	case "route53":
		required = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_HOSTED_ZONE_ID"}
		optional = []string{"AWS_REGION"}
	case "rfc2136":
		required = []string{"RFC2136_NAMESERVER", "RFC2136_TSIG_KEY", "RFC2136_TSIG_SECRET", "RFC2136_TSIG_ALGORITHM", "RFC2136_ZONE"}
	default:
		return nil, errors.New("unsupported ACME DNS provider")
	}
	values := make(map[string]string)
	for _, names := range [][]string{required, optional} {
		for _, name := range names {
			secret := cfg.Credentials[name]
			if secret == "" {
				continue
			}
			if !secret.IsSealed() {
				return nil, fmt.Errorf("ACME credential %s must be sealed", name)
			}
			value, err := opts.Vault.Open(secret, model.AADACMEToken)
			if err != nil {
				return nil, fmt.Errorf("open ACME credential %s with vault", name)
			}
			values[name] = string(value)
		}
	}
	for _, name := range required {
		if values[name] == "" {
			return nil, fmt.Errorf("missing ACME credential %s", name)
		}
	}

	client := *opts.TunnelClient
	client.CheckRedirect = noRedirect
	switch cfg.Provider {
	case "cloudflare":
		zone := values["CF_ZONE_ID"]
		if zone != "" && !validIdentifier(zone) {
			return nil, errors.New("invalid Cloudflare zone ID")
		}
		return &cloudflare{client: &client, zone: zone, token: values["CF_API_TOKEN"]}, nil
	case "route53":
		return newRoute53(&client, values)
	default:
		return newRFC2136(opts, values)
	}
}

func validIdentifier(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
	})
}

type rfc2136 struct {
	opts                   Options
	server, key, algorithm string
	secret, zone           string
}

func newRFC2136(opts Options, values map[string]string) (*rfc2136, error) {
	server, err := netip.ParseAddrPort(values["RFC2136_NAMESERVER"])
	if opts.TunnelDial == nil || err != nil || server.Port() == 0 || server.Addr().Zone() != "" {
		return nil, errors.New("RFC2136 requires a tunnel dialer and a literal nameserver IP:port")
	}
	algorithm := dns.CanonicalName(values["RFC2136_TSIG_ALGORITHM"])
	switch algorithm {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
	default:
		return nil, errors.New("unsupported RFC2136 TSIG algorithm")
	}
	secret := values["RFC2136_TSIG_SECRET"]
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return nil, errors.New("RFC2136 TSIG secret must be base64")
	}
	key, zone := dns.CanonicalName(values["RFC2136_TSIG_KEY"]), dns.CanonicalName(values["RFC2136_ZONE"])
	for _, name := range []string{key, zone} {
		if _, ok := dns.IsDomainName(name); !ok || name == "." {
			return nil, errors.New("invalid RFC2136 TSIG key name or zone")
		}
	}
	return &rfc2136{opts: opts, server: server.String(), key: key, algorithm: algorithm, secret: secret, zone: zone}, nil
}

func (p *rfc2136) present(ctx context.Context, name, value string) (cleanupTXT, error) {
	if !dns.IsSubDomain(p.zone, name) || p.zone == name {
		return nil, errors.New("ACME TXT name is outside RFC2136 zone")
	}
	remove := func(ctx context.Context) error { return p.update(ctx, name, value, true) }
	return remove, p.update(ctx, name, value, false)
}

func (p *rfc2136) update(ctx context.Context, name, value string, remove bool) error {
	conn, err := p.opts.TunnelDial(ctx, "tcp", p.server)
	if err != nil {
		return errors.New("dial RFC2136 nameserver through tunnel")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	txt := []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{value},
	}}
	m := new(dns.Msg).SetUpdate(p.zone)
	if remove {
		m.Remove(txt)
	} else {
		m.Insert(txt)
	}
	m.SetTsig(p.key, p.algorithm, 300, time.Now().Unix())
	c := &dns.Client{Net: "tcp", TsigSecret: map[string]string{p.key: p.secret}}
	reply, _, err := c.ExchangeWithConnContext(ctx, m, &dns.Conn{Conn: conn})
	if err != nil {
		return fmt.Errorf("exchange TSIG update with RFC2136 nameserver through tunnel: %w", err)
	}
	if !reply.Response || reply.Opcode != dns.OpcodeUpdate {
		return errors.New("invalid RFC2136 update response")
	}
	if tsig := reply.IsTsig(); tsig == nil || tsig.Hdr.Name != p.key || tsig.Algorithm != p.algorithm {
		return errors.New("RFC2136 update response lacks matching TSIG")
	}
	if reply.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("RFC2136 nameserver rejected update with rcode %d", reply.Rcode)
	}
	return nil
}

func providerHTTP(ctx context.Context, client *http.Client, req *http.Request, provider string) (*http.Response, error) {
	requestCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	resp, err := client.Do(req.WithContext(requestCtx))
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s request through tunnel failed", provider)
	}
	resp.Body = &cancelBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}
