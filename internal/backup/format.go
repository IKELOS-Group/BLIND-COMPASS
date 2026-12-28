// Package backup implements password-encrypted portable configuration backups.
package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/crypto/argon2"
)

type kdfParams struct {
	Algorithm string `json:"algorithm"`
	MemoryKiB uint32 `json:"memory_kib"`
	Time      uint32 `json:"time"`
	Threads   uint8  `json:"threads"`
	Salt      []byte `json:"salt"`
}

type cipherParams struct {
	Algorithm string `json:"algorithm"`
	Nonce     []byte `json:"nonce"`
}

type header struct {
	Format     string       `json:"format"`
	Version    int          `json:"version"`
	Kind       string       `json:"kind"`
	CreatedAt  string       `json:"created_at"`
	AppVersion string       `json:"app_version"`
	KDF        kdfParams    `json:"kdf"`
	Cipher     cipherParams `json:"cipher"`
}

type envelope struct {
	header
	Ciphertext []byte `json:"ciphertext"`
}

type payload struct {
	SHA256               string             `json:"payload_sha256"`
	IncludesQueryHistory bool               `json:"includes_query_history"`
	ConfigYAML           string             `json:"config_yaml"`
	ZoneFiles            map[string][]byte  `json:"zone_files"`
	ListFiles            map[string][]byte  `json:"list_files"`
	APITokens            map[string][]byte  `json:"api_tokens"`
	SCIM                 model.SCIMSnapshot `json:"scim"`
	Onboarding           []byte             `json:"onboarding"`
	QueryHistory         []byte             `json:"query_history,omitempty"`
}

func (p *payload) clear() {
	for _, files := range []map[string][]byte{p.ZoneFiles, p.ListFiles, p.APITokens} {
		for _, data := range files {
			clear(data)
		}
	}
	clear(p.Onboarding)
	clear(p.QueryHistory)
	p.ConfigYAML = ""
}

func validatePassword(password []byte) error {
	if len(password) < 10 || len(password) > 1024 {
		return errors.New("backup password must be between 10 and 1024 bytes")
	}
	return nil
}

func validKind(kind string) bool {
	switch kind {
	case model.BackupKindManual, model.BackupKindScheduled, model.BackupKindPreUpgrade:
		return true
	default:
		return false
	}
}

func makeHeader(kind, version string, now time.Time) header {
	h := header{
		Format: model.BackupFormatName, Version: model.BackupFormatVersion,
		Kind: kind, AppVersion: version, CreatedAt: now.UTC().Format(time.RFC3339Nano),
		KDF:    kdfParams{Algorithm: "argon2id", MemoryKiB: 65536, Time: 3, Threads: 1, Salt: make([]byte, 32)},
		Cipher: cipherParams{Algorithm: "aes-256-gcm", Nonce: make([]byte, 12)},
	}
	rand.Read(h.KDF.Salt)
	rand.Read(h.Cipher.Nonce)
	return h
}

func (h header) aead(password []byte) (cipher.AEAD, []byte, error) {
	created, err := time.Parse(time.RFC3339Nano, h.CreatedAt)
	if h.Format != model.BackupFormatName || h.Version != model.BackupFormatVersion ||
		!validKind(h.Kind) || err != nil || created.UTC().Format(time.RFC3339Nano) != h.CreatedAt {
		return nil, nil, errors.New("invalid or unsupported backup header")
	}
	k := h.KDF
	if k.Algorithm != "argon2id" || k.MemoryKiB < 19456 || k.MemoryKiB > 262144 ||
		k.Time < 1 || k.Time > 16 || k.Threads < 1 || k.Threads > 8 || len(k.Salt) < 16 || len(k.Salt) > 64 {
		return nil, nil, errors.New("invalid or unsupported backup KDF parameters")
	}
	if h.Cipher.Algorithm != "aes-256-gcm" || len(h.Cipher.Nonce) != 12 {
		return nil, nil, errors.New("invalid or unsupported backup cipher parameters")
	}
	aad, err := json.Marshal(h)
	if err != nil {
		return nil, nil, err
	}
	key := argon2.IDKey(password, k.Salt, k.Time, k.MemoryKiB, k.Threads, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, aad, err
}

func encrypt(h header, p *payload, password []byte) ([]byte, error) {
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	aead, aad, err := h.aead(password)
	if err != nil {
		return nil, err
	}
	e := envelope{header: h, Ciphertext: aead.Seal(nil, h.Cipher.Nonce, plain, aad)}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decrypt(data, password []byte, p *payload) (header, error) {
	var e envelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return header{}, errors.New("invalid backup JSON")
	}
	if len(e.Ciphertext) < 16 {
		return header{}, errors.New("invalid backup ciphertext")
	}
	aead, aad, err := e.aead(password)
	if err != nil {
		return header{}, err
	}
	plain, err := aead.Open(nil, e.Cipher.Nonce, e.Ciphertext, aad)
	if err != nil {
		return header{}, errors.New("backup authentication failed")
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, p); err != nil {
		return header{}, errors.New("invalid backup payload JSON")
	}
	return e.header, nil
}
