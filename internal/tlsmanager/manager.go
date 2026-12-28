// Package tlsmanager supplies and renews certificates for inbound TLS.
package tlsmanager

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/tunnelhttp"
)

type Options struct {
	Vault        model.SecretVault
	Store        model.ConfigStore
	TunnelClient *http.Client
	TunnelDial   func(ctx context.Context, network, hostport string) (net.Conn, error)
	Resolver     tunnelhttp.Resolver
	Logger       *slog.Logger

	// OnCertificateNames receives a copy of the current SANs under the manager lock.
	OnCertificateNames func([]string)
}

type Status struct {
	Mode              string    `json:"mode"`
	Subject           string    `json:"subject,omitempty"`
	SANs              []string  `json:"sans,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotAfter          time.Time `json:"not_after,omitzero"`
	LastError         string    `json:"last_error,omitempty"`
	NextRenewal       time.Time `json:"next_renewal,omitzero"`
	FingerprintSHA256 string    `json:"fingerprint_sha256,omitempty"`
	SelfSigned        bool      `json:"self_signed,omitempty"`
}

type Manager struct {
	opts Options

	mu     sync.RWMutex
	active *profile
	certs  []*tls.Certificate
	status Status
	worker chan struct{}
	closed bool
}

type profile struct {
	cfg         model.TLSConfig
	ctx         context.Context
	cancel      context.CancelFunc
	pem         *pemFiles
	acme        *acmeIssuer
	acmeRenewal time.Time
}

func New(opts Options) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{opts: opts, active: &profile{ctx: ctx, cancel: cancel}}
}

// Configure validates and installs a source. Remote certificates are fetched by Start.
func (m *Manager) Configure(cfg model.TLSConfig) error {
	cfg = (&model.Config{TLS: cfg}).Clone().TLS
	var err error
	cfg.Domains, err = normalizeDomains(cfg.Domains, cfg.Mode == "acme")
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("TLS manager is closed")
	}
	if reflect.DeepEqual(cfg, m.active.cfg) {
		return nil
	}

	p := &profile{cfg: cfg}
	var certs []*tls.Certificate
	switch cfg.Mode {
	case "":
	case "pem":
		p.pem, certs, err = loadPEM(cfg, m.opts.Vault)
	case "tailscale":
		if !ValidTailscaleSocket(cfg.Tailscale) {
			err = errors.New("tailscaled requires an absolute path to tailscaled.sock or tailscaled.socket")
		}
	case "acme":
		p.acme, err = newACMEIssuer(m.opts, cfg)
	default:
		err = errors.New("unsupported TLS mode")
	}
	if err != nil {
		return err
	}

	var cacheErr error
	if p.acme != nil {
		var cert *tls.Certificate
		cert, cacheErr = p.acme.cachedCertificate()
		if cert != nil && cacheErr == nil {
			certs = []*tls.Certificate{cert}
			p.acmeRenewal = renewalTime(cert)
		}
	}
	// A refresh with the same names can continue to serve the current pair.
	if len(certs) == 0 && (cfg.Mode == "acme" || cfg.Mode == "tailscale") && cfg.Mode == m.active.cfg.Mode &&
		slices.Equal(cfg.Domains, m.active.cfg.Domains) {
		certs = m.certs
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	m.active.cancel()
	m.active = p
	m.status = Status{Mode: cfg.Mode, NextRenewal: p.acmeRenewal}
	if cacheErr != nil {
		m.status.LastError = cacheErr.Error()
		if m.opts.Logger != nil {
			m.opts.Logger.Warn("cached ACME certificate unavailable", "error", cacheErr)
		}
	}
	m.setCertificates(certs)
	return nil
}

func normalizeDomains(in []string, wildcard bool) ([]string, error) {
	var names []string
	for _, domain := range in {
		name := strings.ToLower(strings.TrimSuffix(domain, "."))
		hostname := name
		if wildcard {
			hostname = strings.TrimPrefix(hostname, "*.")
		}
		_, ipErr := netip.ParseAddr(hostname)
		if len(hostname) > 253 || ipErr == nil {
			return nil, errors.New("TLS domains must be DNS names")
		}
		for label := range strings.SplitSeq(hostname, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
				strings.ContainsFunc(label, func(c rune) bool {
					return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
				}) {
				return nil, errors.New("TLS domains must be DNS names")
			}
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func (m *Manager) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.worker != nil {
		return
	}
	m.worker = make(chan struct{})
	go m.run(m.worker)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.active.cancel()
	done := m.worker
	m.mu.Unlock()
	if done != nil {
		<-done
	}
	return nil
}

func (m *Manager) TLSConfig(nextProtos ...string) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     slices.Clone(nextProtos),
		GetCertificate: m.getCertificate,
	}
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.status.Mode == "" {
		return nil, errors.New("TLS mode is required for DoT and DoH")
	}
	if len(m.certs) == 0 {
		return nil, errors.New("TLS certificate is not available")
	}
	for _, cert := range m.certs {
		if cert.Leaf.VerifyHostname(hello.ServerName) == nil {
			return cert, nil
		}
	}
	return m.certs[0], nil
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.status
	s.SANs = slices.Clone(s.SANs)
	return s
}

// setCertificates is called under mu.
func (m *Manager) setCertificates(certs []*tls.Certificate) {
	m.certs = certs
	m.status.SANs = nil
	if m.opts.OnCertificateNames != nil {
		defer func() { m.opts.OnCertificateNames(slices.Clone(m.status.SANs)) }()
	}
	if len(certs) == 0 {
		return
	}
	leaf := certs[0].Leaf
	m.status.Subject, m.status.Issuer = leaf.Subject.String(), leaf.Issuer.String()
	m.status.NotAfter = leaf.NotAfter
	m.status.FingerprintSHA256 = strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(leaf.Raw)), " ", ":")
	m.status.SelfSigned = leaf.Subject.String() == leaf.Issuer.String() && leaf.CheckSignatureFrom(leaf) == nil
	for _, cert := range certs {
		leaf := cert.Leaf
		if leaf.NotAfter.Before(m.status.NotAfter) {
			m.status.NotAfter = leaf.NotAfter
		}
		for _, name := range leaf.DNSNames {
			if !slices.Contains(m.status.SANs, name) {
				m.status.SANs = append(m.status.SANs, name)
			}
		}
		for _, ip := range leaf.IPAddresses {
			if name := ip.String(); !slices.Contains(m.status.SANs, name) {
				m.status.SANs = append(m.status.SANs, name)
			}
		}
	}
}

func (m *Manager) run(done chan struct{}) {
	defer close(done)
	for {
		m.mu.RLock()
		p, closed := m.active, m.closed
		m.mu.RUnlock()
		if closed {
			return
		}
		switch p.cfg.Mode {
		case "pem":
			if p.pem != nil {
				m.watchPEM(p)
			}
		case "tailscale":
			m.refresh(p, func(ctx context.Context) ([]*tls.Certificate, time.Time, error) {
				certs, err := tailscaleCertificates(ctx, p.cfg)
				return certs, time.Now().Add(24 * time.Hour), err
			})
		case "acme":
			m.runACME(p)
		}
		<-p.ctx.Done()
	}
}

func (m *Manager) refresh(p *profile, fetch func(context.Context) ([]*tls.Certificate, time.Time, error)) {
	backoff := time.Second
	for p.ctx.Err() == nil {
		ctx, cancel := context.WithTimeout(p.ctx, 15*time.Minute)
		certs, next, err := fetch(ctx)
		cancel()
		if err != nil {
			next = time.Now().Add(jitter(backoff))
			backoff = min(backoff*2, time.Hour)
		} else {
			backoff = time.Second
		}
		if !m.publish(p, certs, next, err) || !wait(p.ctx, time.Until(next)) {
			return
		}
	}
}

func (m *Manager) publish(p *profile, certs []*tls.Certificate, next time.Time, err error) bool {
	m.mu.Lock()
	if m.active != p || m.closed {
		m.mu.Unlock()
		return false
	}
	m.status.NextRenewal = next
	m.status.LastError = ""
	if err == nil {
		if len(certs) != 0 {
			m.setCertificates(certs)
		}
	} else {
		m.status.LastError = err.Error()
	}
	m.mu.Unlock()
	if err != nil && m.opts.Logger != nil {
		m.opts.Logger.Warn("TLS certificate refresh failed", "mode", p.cfg.Mode, "error", err)
	}
	return true
}

func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}

func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.9 + 0.2*rand.Float64()))
}

func renewalTime(cert *tls.Certificate) time.Time {
	lifetime := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
	return cert.Leaf.NotAfter.Add(-jitter(lifetime / 3))
}

func validateCoverage(cert *tls.Certificate, names []string) error {
	now := time.Now()
	if now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
		return errors.New("certificate is outside its validity period")
	}
	for _, name := range names {
		if strings.HasPrefix(name, "*.") {
			if slices.Contains(cert.Leaf.DNSNames, name) {
				continue
			}
		} else if cert.Leaf.VerifyHostname(name) == nil {
			continue
		}
		return fmt.Errorf("certificate does not cover %s", name)
	}
	return nil
}
