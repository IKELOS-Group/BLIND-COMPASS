// Package vault encrypts configuration secrets at rest and in HA snapshots.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
)

const (
	keySize    = 32
	nonceSize  = 12
	saltSize   = 32
	wrapPrefix = model.SealedPrefix + "ha:"
)

var errEnvelope = errors.New("invalid secret envelope")

type Vault struct {
	aead cipher.AEAD
}

var _ model.SecretVault = (*Vault)(nil)

func NewFromKey(key []byte) (*Vault, error) {
	if len(key) != keySize {
		return nil, errors.New("vault key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// Open uses the environment override when set, otherwise loading or creating path.
func Open(path string) (*Vault, error) {
	if value, set := os.LookupEnv("BLIND_COMPASS_VAULT_KEY"); set {
		key, err := decodeKey(value)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		return NewFromKey(key)
	}

	key, err := readKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = createKey(path); err == nil {
			key, err = readKey(path)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vault keyfile: %w", err)
	}
	defer clear(key)
	return NewFromKey(key)
}

func decodeKey(value string) ([]byte, error) {
	key := make([]byte, keySize+2)
	encoded := []byte(value)
	defer clear(encoded)
	var n int
	var err error
	switch len(encoded) {
	case hex.EncodedLen(keySize):
		n, err = hex.Decode(key, encoded)
	case base64.StdEncoding.EncodedLen(keySize):
		n, err = base64.StdEncoding.Strict().Decode(key, encoded)
	case base64.RawStdEncoding.EncodedLen(keySize):
		n, err = base64.RawStdEncoding.Strict().Decode(key, encoded)
	}
	if err == nil && n == keySize {
		return key[:keySize], nil
	}
	clear(key)
	return nil, errors.New("BLIND_COMPASS_VAULT_KEY must encode 32 bytes as base64 or hex")
}

func readKey(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != keySize {
		return nil, errors.New("expected a private regular file containing 32 bytes")
	}

	key := make([]byte, keySize)
	if _, err := io.ReadFull(f, key); err != nil {
		clear(key)
		return nil, err
	}
	var extra [1]byte
	n, err := f.Read(extra[:])
	clear(extra[:])
	if n != 0 || err != io.EOF {
		clear(key)
		return nil, errors.New("expected exactly 32 bytes")
	}
	return key, nil
}

func createKey(path string) error {
	dir := filepath.Dir(path)
	// CreateTemp uses O_EXCL and 0600. Publish the synced file using a
	// no-clobber link so simultaneous openers can never read a partial key.
	f, err := os.CreateTemp(dir, ".vault-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	var key [keySize]byte
	defer clear(key[:])
	rand.Read(key[:])
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(key[:]); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (v *Vault) Seal(plaintext []byte, aad string) (model.Secret, error) {
	return seal(v.aead, model.SealedPrefix, nil, plaintext, aad), nil
}

func (v *Vault) Open(s model.Secret, aad string) ([]byte, error) {
	data, err := decodeEnvelope(s, model.SealedPrefix, nonceSize+v.aead.Overhead())
	if err != nil {
		return nil, err
	}
	return open(v.aead, model.SealedPrefix, data, aad)
}

// Wrap encrypts a secret for transfer between vaults with different master keys.
func Wrap(plaintext, clusterToken []byte, aad string) (model.Secret, error) {
	var salt [saltSize]byte
	rand.Read(salt[:])
	v, err := transportVault(clusterToken, salt[:])
	if err != nil {
		return "", err
	}
	return seal(v.aead, wrapPrefix, salt[:], plaintext, aad), nil
}

func Unwrap(s model.Secret, clusterToken []byte, aad string) ([]byte, error) {
	data, err := decodeEnvelope(s, wrapPrefix, saltSize+nonceSize+16)
	if err != nil {
		return nil, err
	}
	v, err := transportVault(clusterToken, data[:saltSize])
	if err != nil {
		return nil, errEnvelope
	}
	return open(v.aead, wrapPrefix, data[saltSize:], aad)
}

func transportVault(token, salt []byte) (*Vault, error) {
	if len(token) == 0 {
		return nil, errors.New("cluster token is required")
	}
	key, err := hkdf.Key(sha256.New, token, salt, "blind-compass/"+wrapPrefix, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return NewFromKey(key)
}

func seal(aead cipher.AEAD, prefix string, salt, plaintext []byte, aad string) model.Secret {
	buf := make([]byte, len(salt)+nonceSize, len(salt)+nonceSize+len(plaintext)+aead.Overhead())
	copy(buf, salt)
	nonce := buf[len(salt):]
	rand.Read(nonce)
	buf = aead.Seal(buf, nonce, plaintext, []byte(prefix+aad))
	return model.Secret(prefix + base64.StdEncoding.EncodeToString(buf))
}

func decodeEnvelope(s model.Secret, prefix string, minSize int) ([]byte, error) {
	encoded, ok := strings.CutPrefix(string(s), prefix)
	if !ok || strings.ContainsAny(encoded, "\r\n") {
		return nil, errEnvelope
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) < minSize {
		return nil, errEnvelope
	}
	return data, nil
}

func open(aead cipher.AEAD, prefix string, data []byte, aad string) ([]byte, error) {
	plaintext, err := aead.Open(nil, data[:nonceSize], data[nonceSize:], []byte(prefix+aad))
	if err != nil {
		return nil, errEnvelope
	}
	return plaintext, nil
}
