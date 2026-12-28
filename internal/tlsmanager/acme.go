package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/tunnelhttp"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
)

const acmeBucket = "acme"

type acmeIssuer struct {
	opts       Options
	directory  string
	email      string
	names      []string
	accountKey string
	certKey    string
	provider   dnsProvider
	pending    cleanupTXT
}

type cleanupTXT func(context.Context) error

type dnsProvider interface {
	present(ctx context.Context, name, value string) (cleanupTXT, error)
}

func newACMEIssuer(opts Options, cfg model.TLSConfig) (*acmeIssuer, error) {
	if cfg.ACME == nil || len(cfg.Domains) == 0 {
		return nil, errors.New("ACME requires settings and at least one DNS domain")
	}
	if tunnelhttp.CheckClient(opts.TunnelClient) != nil ||
		opts.Resolver == nil || opts.Store == nil || opts.Vault == nil {
		return nil, errors.New("ACME requires a tunnel HTTP client, resolver, KV store and vault")
	}
	directory := cfg.ACME.DirectoryURL
	if directory == "" {
		directory = acme.LetsEncryptURL
	}
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("ACME directory must be an HTTPS URL")
	}
	provider, err := newProvider(opts, cfg.ACME)
	if err != nil {
		return nil, err
	}
	names := slices.Clone(cfg.Domains)
	slices.Sort(names)
	return &acmeIssuer{
		opts: opts, directory: directory, email: cfg.ACME.Email, names: names, provider: provider,
		accountKey: acmeKey("account", directory, cfg.ACME.Email),
		certKey:    acmeKey("certificate", directory, names...),
	}, nil
}

func acmeKey(kind, directory string, parts ...string) string {
	hash := sha256.Sum256([]byte(directory + "\x00" + strings.Join(parts, "\x00")))
	return fmt.Sprintf("%s/%x", kind, hash)
}

func (m *Manager) runACME(p *profile) {
	a := p.acme
	defer func() {
		if a.pending != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(p.ctx), 10*time.Second)
			defer cancel()
			if err := a.cleanup(ctx); err != nil && m.opts.Logger != nil {
				m.opts.Logger.Warn("TLS challenge cleanup failed", "error", err)
			}
		}
	}()
	if !p.acmeRenewal.IsZero() && !wait(p.ctx, time.Until(p.acmeRenewal)) {
		return
	}
	m.refresh(p, func(ctx context.Context) ([]*tls.Certificate, time.Time, error) {
		cert, err := a.issue(ctx)
		if err != nil {
			return nil, time.Time{}, err
		}
		return []*tls.Certificate{cert}, maxTime(time.Now().Add(time.Second), renewalTime(cert)), nil
	})
}

func (a *acmeIssuer) cachedCertificate() (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cached, err := a.load(ctx, a.certKey)
	if err != nil || len(cached) == 0 {
		return nil, err
	}
	defer clear(cached)
	cert, err := parsePair(cached, cached)
	if err != nil {
		return nil, err
	}
	return cert, validateCoverage(cert, a.names)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (a *acmeIssuer) load(ctx context.Context, key string) ([]byte, error) {
	value, err := a.opts.Store.KVGet(ctx, acmeBucket, key)
	if err != nil {
		return nil, errors.New("read ACME state from KV store")
	}
	if value == nil {
		return nil, nil
	}
	plain, err := a.opts.Vault.Open(model.Secret(value), model.AADTLSKey+":"+key)
	if err != nil {
		return nil, errors.New("open sealed ACME state")
	}
	return plain, nil
}

func (a *acmeIssuer) save(ctx context.Context, key string, plain []byte) error {
	sealed, err := a.opts.Vault.Seal(plain, model.AADTLSKey+":"+key)
	if err != nil || !sealed.IsSealed() {
		return errors.New("seal ACME state")
	}
	if err := a.opts.Store.KVPut(ctx, acmeBucket, key, []byte(sealed)); err != nil {
		return errors.New("persist sealed ACME state")
	}
	return nil
}

func (a *acmeIssuer) account(ctx context.Context) (*ecdsa.PrivateKey, error) {
	der, err := a.load(ctx, a.accountKey)
	if err != nil {
		return nil, err
	}
	if der != nil {
		return x509.ParseECPrivateKey(der)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err = x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, a.save(ctx, a.accountKey, der)
}

func (a *acmeIssuer) issue(ctx context.Context) (*tls.Certificate, error) {
	key, err := a.account(ctx)
	if err != nil {
		return nil, fmt.Errorf("load ACME account key: %w", err)
	}
	client := &acme.Client{Key: key, DirectoryURL: a.directory, HTTPClient: a.opts.TunnelClient}
	if _, err := client.Discover(ctx); err != nil {
		return nil, acmeFailure("discover directory through tunnel", err)
	}
	if err := a.cleanup(ctx); err != nil {
		return nil, err
	}
	account := &acme.Account{}
	if a.email != "" {
		account.Contact = []string{"mailto:" + a.email}
	}
	if _, err := client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, acmeFailure("register account", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(a.names...))
	if err != nil {
		return nil, acmeFailure("create order", err)
	}
	for _, authURL := range order.AuthzURLs {
		if err := a.authorize(ctx, client, authURL); err != nil {
			return nil, err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, acmeFailure("wait for order", err)
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: a.names}, certKey)
	if err != nil {
		return nil, fmt.Errorf("build ACME CSR: %w", err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, acmeFailure("finalize order", err)
	}
	privateDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER})
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	cert, err := parsePair(certPEM, privatePEM)
	if err != nil {
		return nil, err
	}
	if err := validateCoverage(cert, a.names); err != nil {
		return nil, err
	}
	if err := a.save(ctx, a.certKey, append(certPEM, privatePEM...)); err != nil {
		return nil, err
	}
	return cert, nil
}

func (a *acmeIssuer) authorize(ctx context.Context, client *acme.Client, authURL string) error {
	auth, err := client.GetAuthorization(ctx, authURL)
	if err != nil {
		return acmeFailure("read authorization", err)
	}
	domain := strings.ToLower(auth.Identifier.Value)
	requested := domain
	if auth.Wildcard {
		requested = "*." + domain
	}
	if auth.Identifier.Type != "dns" || !slices.Contains(a.names, requested) {
		return errors.New("ACME returned an authorization for an unrequested identifier")
	}
	if auth.Status == acme.StatusValid {
		return nil
	}
	for _, challenge := range auth.Challenges {
		if challenge.Type != "dns-01" {
			continue
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return acmeFailure("build DNS-01 challenge", err)
		}
		return a.completeChallenge(ctx, client, authURL, challenge, dns.Fqdn("_acme-challenge."+domain), value)
	}
	return errors.New("ACME authorization has no DNS-01 challenge")
}

func (a *acmeIssuer) completeChallenge(ctx context.Context, client *acme.Client, authURL string, challenge *acme.Challenge, name, value string) (err error) {
	defer func() {
		// A canceled order must still remove any TXT value it published.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err = errors.Join(err, a.cleanup(cleanupCtx))
	}()
	a.pending, err = a.provider.present(ctx, name, value)
	if err != nil {
		return err
	}
	if err := waitForTXT(ctx, a.opts.Resolver, name, value); err != nil {
		return err
	}
	if _, err := client.Accept(ctx, challenge); err != nil {
		return acmeFailure("accept DNS-01 challenge", err)
	}
	if _, err := client.WaitAuthorization(ctx, authURL); err != nil {
		return acmeFailure("validate DNS-01 challenge", err)
	}
	return nil
}

func (a *acmeIssuer) cleanup(ctx context.Context) error {
	if a.pending == nil {
		return nil
	}
	if err := a.pending(ctx); err != nil {
		return fmt.Errorf("clean up ACME TXT record: %w", err)
	}
	a.pending = nil
	return nil
}

func waitForTXT(ctx context.Context, resolver tunnelhttp.Resolver, name, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeTXT)
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		msg, _, err := resolver.Resolve(probe, q.Copy())
		cancel()
		if err == nil && msg != nil && msg.Rcode == dns.RcodeSuccess {
			for _, rr := range msg.Answer {
				if txt, ok := rr.(*dns.TXT); ok && strings.EqualFold(txt.Hdr.Name, name) &&
					strings.Join(txt.Txt, "") == value {
					return nil
				}
			}
		}
		if !wait(ctx, 3*time.Second) {
			break
		}
	}
	return fmt.Errorf("ACME TXT propagation check through tunnel: %w", ctx.Err())
}

// ACME responses can contain arbitrary server-provided text. Keep status and logs local.
func acmeFailure(action string, err error) error {
	var apiErr *acme.Error
	switch {
	case errors.Is(err, model.ErrNoEgress):
		return fmt.Errorf("ACME %s: %w", action, model.ErrNoEgress)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("ACME %s: %w", action, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("ACME %s: %w", action, context.DeadlineExceeded)
	case errors.As(err, &apiErr):
		return fmt.Errorf("ACME %s: HTTP %d", action, apiErr.StatusCode)
	default:
		return fmt.Errorf("ACME %s failed", action)
	}
}
