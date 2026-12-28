package homelan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
)

func FormatFingerprintSHA256(der []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(der)), " ", ":")
}

type LoadedCert struct {
	TLSCert           tls.Certificate
	Leaf              *x509.Certificate
	CertPEM           []byte
	FingerprintSHA256 string
	CertPath, KeyPath string
	Regenerated       bool
}

func EnsureCertificate(dataDir string, ip netip.Addr, now time.Time) (*LoadedCert, error) {
	if !ip.Is4() {
		return nil, errors.New("console certificate requires an IPv4 address")
	}
	certPath := filepath.Join(dataDir, "console-cert.pem")
	keyPath := filepath.Join(dataDir, "console-key.pem")
	load := func(certPEM, keyPEM []byte, regenerated bool) (*LoadedCert, error) {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		if pair.Leaf == nil {
			pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				return nil, err
			}
		}
		return &LoadedCert{
			TLSCert: pair, Leaf: pair.Leaf, CertPEM: certPEM,
			FingerprintSHA256: FormatFingerprintSHA256(pair.Leaf.Raw),
			CertPath:          certPath, KeyPath: keyPath, Regenerated: regenerated,
		}, nil
	}
	if keyPEM, err := readConsolePEM(keyPath, true); err == nil {
		if certPEM, err := readConsolePEM(certPath, false); err == nil {
			if existing, err := load(certPEM, keyPEM, false); err == nil &&
				existing.Leaf.VerifyHostname(ip.String()) == nil &&
				!now.Before(existing.Leaf.NotBefore) &&
				existing.Leaf.NotAfter.Sub(now) >= 30*24*time.Hour {
				return existing, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{model.FullProductName}, CommonName: ip.String()},
		IPAddresses:           []net.IP{net.IP(ip.AsSlice())},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeConsolePEM(keyPath, ".console-key-*", keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("write console key: %w", err)
	}
	if err := writeConsolePEM(certPath, ".console-cert-*", certPEM, 0644); err != nil {
		return nil, fmt.Errorf("write console certificate: %w", err)
	}
	return load(certPEM, keyPEM, true)
}

func readConsolePEM(path string, private bool) ([]byte, error) {
	const limit = 16 << 10
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit || private && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe console PEM file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if len(data) > limit {
		return nil, errors.New("console PEM file exceeds size limit")
	}
	return data, err
}

func writeConsolePEM(path, pattern string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
