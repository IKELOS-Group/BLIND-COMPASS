package tlsmanager

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"blind-compass/internal/model"
)

// ValidTailscaleSocket accepts the default or an absolute tailscaled socket path.
func ValidTailscaleSocket(path string) bool {
	base := filepath.Base(path)
	return path == "" || (filepath.IsAbs(path) && !strings.ContainsRune(path, 0) &&
		(base == "tailscaled.sock" || base == "tailscaled.socket"))
}

func tailscaleCertificates(ctx context.Context, cfg model.TLSConfig) ([]*tls.Certificate, error) {
	socket := cfg.Tailscale
	if socket == "" {
		socket = "/var/run/tailscale/tailscaled.sock"
		if runtime.GOOS == "darwin" {
			socket = "/var/run/tailscaled.socket"
		}
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	client := &http.Client{Transport: transport, Timeout: time.Minute, CheckRedirect: noRedirect}
	names := cfg.Domains
	if len(names) == 0 {
		b, err := tailscaleGet(ctx, client, "status?peers=false")
		if err != nil {
			return nil, err
		}
		var status struct{ CertDomains []string }
		if err := json.Unmarshal(b, &status); err != nil {
			return nil, errors.New("invalid tailscaled status response")
		}
		names, err = normalizeDomains(status.CertDomains, false)
		if err != nil || len(names) == 0 {
			return nil, errors.New("tailscaled has no certificate domains")
		}
	}
	var certs []*tls.Certificate
	for _, name := range names {
		pair, err := tailscaleGet(ctx, client, "cert/"+url.PathEscape(name)+"?type=pair&min_validity=720h")
		if err != nil {
			return nil, err
		}
		// X509KeyPair finds the certificate and key blocks in the same body.
		cert, err := parsePair(pair, pair)
		if err != nil {
			return nil, err
		}
		if err := validateCoverage(cert, []string{name}); err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func tailscaleGet(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/"+path, nil)
	if err != nil {
		return nil, errors.New("create tailscaled request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request tailscaled over Unix socket: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tailscaled returned HTTP %d", resp.StatusCode)
	}
	return readLimited(resp.Body, maxPEMSize)
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
