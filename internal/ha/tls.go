package ha

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"blind-compass/internal/model"
)

const identityAAD = "ha-tls-identity"

type identity struct {
	CertPEM []byte
	KeyPEM  []byte
}

func (m *Manager) serverTLS(ctx context.Context, cfg model.HAConfig) (*tls.Config, string, error) {
	addr, _ := netip.ParseAddrPort(cfg.ListenAddress)
	name := cfg.ServerName
	if name == "" {
		name = addr.Addr().WithZone("").String()
	}
	if m.opts.TLSConfig != nil {
		if managed := m.opts.TLSConfig(); managed != nil {
			ready := len(managed.Certificates) > 0
			if !ready && managed.GetCertificate != nil {
				cert, err := managed.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
				ready = err == nil && cert != nil
			}
			if ready {
				return managed.Clone(), "", nil
			}
		}
	}

	// Keep the fallback stable across restarts so a paired secondary keeps
	// trusting it. Bind separate identities to different advertised names.
	id, err := m.localIdentity(ctx, name)
	if err != nil {
		return nil, "", fmt.Errorf("HA TLS identity: %w", err)
	}
	defer clear(id.KeyPEM)
	cert, err := tls.X509KeyPair(id.CertPEM, id.KeyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("load HA TLS key pair: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, string(id.CertPEM), nil
}

func (m *Manager) localIdentity(ctx context.Context, name string) (identity, error) {
	key := identityAAD + ":" + name
	sealed, err := m.opts.Store.KVGet(ctx, "ha", key)
	if err != nil {
		return identity{}, err
	}
	var id identity
	if sealed != nil {
		data, err := m.opts.Vault.Open(model.Secret(sealed), key)
		if err != nil {
			return id, err
		}
		defer clear(data)
		if err := json.Unmarshal(data, &id); err != nil {
			clear(id.KeyPEM)
			return identity{}, errors.New("invalid stored HA identity")
		}
		return id, nil
	}

	id, err = newIdentity(name)
	if err != nil {
		return identity{}, err
	}
	data, err := json.Marshal(id)
	if err == nil {
		defer clear(data)
		var secret model.Secret
		secret, err = m.opts.Vault.Seal(data, key)
		if err == nil {
			err = m.opts.Store.KVPut(ctx, "ha", key, []byte(secret))
		}
	}
	if err != nil {
		clear(id.KeyPEM)
		return identity{}, err
	}
	return id, nil
}

func newIdentity(name string) (identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return identity{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return identity{}, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return identity{}, err
	}
	defer clear(privateDER)
	return identity{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
	}, nil
}

func clientTLS(cfg model.HAConfig) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if cfg.CAPEM != "" {
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("HA ca_pem contains no certificates")
		}
	}
	return c, nil
}
