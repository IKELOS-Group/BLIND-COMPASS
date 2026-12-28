package tlsmanager

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"blind-compass/internal/model"
)

const maxPEMSize = 1 << 20

type pemFiles struct {
	paths [2]string
	data  [2][]byte
	info  [2]os.FileInfo
}

func loadPEM(cfg model.TLSConfig, vault model.SecretVault) (*pemFiles, []*tls.Certificate, error) {
	p := &pemFiles{data: [2][]byte{[]byte(cfg.CertPEM), nil}}
	if cfg.CertPEM == "" {
		p.paths[0] = cfg.CertFile
	}
	if cfg.KeyPEM == "" {
		p.paths[1] = cfg.KeyFile
	} else {
		if vault == nil || !cfg.KeyPEM.IsSealed() {
			return nil, nil, errors.New("inline TLS key must be sealed by the vault")
		}
		key, err := vault.Open(cfg.KeyPEM, model.AADTLSKey)
		if err != nil {
			return nil, nil, errors.New("open inline TLS key with vault")
		}
		p.data[1] = key
	}
	cert, err := p.reload()
	if err != nil {
		return nil, nil, err
	}
	if p.paths == [2]string{} {
		p = nil
	}
	return p, []*tls.Certificate{cert}, nil
}

func (p *pemFiles) reload() (*tls.Certificate, error) {
	var info [2]os.FileInfo
	data := p.data
	changed := p.paths == [2]string{}
	for i, path := range p.paths {
		if path == "" {
			continue
		}
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("stat TLS PEM file: %w", err)
		}
		if !st.Mode().IsRegular() || st.Size() > maxPEMSize {
			return nil, errors.New("TLS PEM file must be a regular file of at most 1 MiB")
		}
		info[i] = st
		last := p.info[i]
		if last == nil || !os.SameFile(last, st) || last.Size() != st.Size() || !last.ModTime().Equal(st.ModTime()) {
			changed = true
		}
	}
	if !changed {
		return nil, nil
	}
	for i, path := range p.paths {
		if path != "" {
			b, err := readPEMFile(path)
			if err != nil {
				return nil, fmt.Errorf("read TLS PEM file: %w", err)
			}
			data[i] = b
		}
	}
	cert, err := parsePair(data[0], data[1])
	if err == nil {
		p.info = info
	}
	return cert, err
}

func readPEMFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, maxPEMSize)
}

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if int64(len(b)) > maxBytes {
		return nil, errors.New("response exceeds size limit")
	}
	return b, err
}

func parsePair(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate/key pair: %w", err)
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, errors.New("parse TLS leaf certificate")
		}
	}
	return &cert, nil
}

func (m *Manager) watchPEM(p *profile) {
	for wait(p.ctx, time.Second) {
		cert, err := p.pem.reload()
		var certs []*tls.Certificate
		if cert != nil {
			certs = []*tls.Certificate{cert}
		}
		if !m.publish(p, certs, time.Time{}, err) {
			return
		}
	}
}
