package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"blind-compass/internal/model"
)

func TestSealAuthenticatesNonceVersionAndLabel(t *testing.T) {
	v, err := NewFromKey(bytes.Repeat([]byte{1}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := NewFromKey(bytes.Repeat([]byte{2}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("secret to seal")
	const aad = model.AADACMEToken
	nonces := make(map[string]bool)
	var sealed model.Secret
	for range 512 {
		sealed, err = v.Seal(plain, aad)
		if err != nil || !sealed.IsSealed() {
			t.Fatal("expected a sealed secret", err)
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(string(sealed), model.SealedPrefix))
		if err != nil || len(b) != nonceSize+len(plain)+v.aead.Overhead() {
			t.Fatal("invalid envelope", err)
		}
		nonce := string(b[:nonceSize])
		if nonces[nonce] {
			t.Fatal("nonce reused")
		}
		nonces[nonce] = true
	}
	got, err := v.Open(sealed, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("could not decrypt", err)
	}

	payload, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(string(sealed), model.SealedPrefix))
	payload[len(payload)-1] ^= 1
	tampered := model.Secret(model.SealedPrefix + base64.StdEncoding.EncodeToString(payload))
	for _, tc := range []struct {
		name  string
		v     *Vault
		value model.Secret
		aad   string
	}{
		{"tampered", v, tampered, aad},
		{"wrong label", v, sealed, model.AADTLSKey},
		{"wrong key", wrong, sealed, aad},
		{"wrong version", v, model.Secret(strings.Replace(string(sealed), ":v1:", ":v2:", 1)), aad},
		{"noncanonical encoding", v, sealed + "\n", aad},
		{"plaintext", v, model.Secret(plain), aad},
		{"truncated", v, model.SealedPrefix + "AAAA", aad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.v.Open(tc.value, tc.aad)
			if got != nil || err != errEnvelope {
				t.Fatal("expected opaque envelope error", err)
			}
		})
	}
	if _, err := NewFromKey(make([]byte, 31)); err == nil {
		t.Fatal("invalid key length accepted")
	}
}

func unsetKeyEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BLIND_COMPASS_VAULT_KEY", "")
	if err := os.Unsetenv("BLIND_COMPASS_VAULT_KEY"); err != nil {
		t.Fatal(err)
	}
}

func TestKeyfileCreateAndConcurrentOpen(t *testing.T) {
	unsetKeyEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "master")
	const openers = 16
	type result struct {
		v   *Vault
		err error
	}
	results := make(chan result, openers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range openers {
		wg.Go(func() {
			<-start
			v, err := Open(path)
			results <- result{v, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var all []*Vault
	for res := range results {
		if res.err != nil {
			t.Fatal(res.err)
		}
		all = append(all, res.v)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || info.Size() != keySize {
		t.Fatalf("keyfile has mode %o and size %d", info.Mode().Perm(), info.Size())
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("unexpected staging files", err)
	}
	secret, err := all[0].Seal([]byte("same key"), model.AADHAToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range all {
		got, err := v.Open(secret, model.AADHAToken)
		if err != nil || string(got) != "same key" {
			t.Fatal("openers used different keys", err)
		}
	}
}

func TestKeyfileRefusesUnsafeFiles(t *testing.T) {
	unsetKeyEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, make([]byte, keySize), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0640, 0604, 0620} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Fatalf("accepted unsafe keyfile mode %o", mode)
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	missing := filepath.Join(dir, "missing")
	for i, target := range []string{path, missing} {
		name := link + strings.Repeat("x", i)
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(name); err == nil {
			t.Fatal("accepted symlinked keyfile")
		}
	}
	if err := os.WriteFile(path, make([]byte, keySize+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("accepted oversized keyfile")
	}
}

func TestEnvironmentOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unused")
	k := bytes.Repeat([]byte{17}, keySize)
	v, err := NewFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := v.Seal([]byte("from env"), model.AADTLSKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k)} {
		t.Setenv("BLIND_COMPASS_VAULT_KEY", encoded)
		got, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := got.Open(secret, model.AADTLSKey)
		if err != nil || string(plain) != "from env" {
			t.Fatal("override used wrong key", err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("override touched key path", err)
	}
	for _, encoded := range []string{"", "not-a-key", hex.EncodeToString(k[:31]), base64.StdEncoding.EncodeToString(append(k, 0))} {
		t.Setenv("BLIND_COMPASS_VAULT_KEY", encoded)
		if _, err := Open(path); err == nil || (encoded != "" && strings.Contains(err.Error(), encoded)) {
			t.Fatal("invalid env key was accepted or disclosed")
		}
	}
}

func TestWrapTransfersAcrossVaults(t *testing.T) {
	left, err := NewFromKey(make([]byte, keySize))
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFromKey(bytes.Repeat([]byte{1}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	const aad = model.AADHAToken
	token := []byte("synthetic cluster token")
	start := []byte("locally protected")
	local, err := left.Seal(start, aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := right.Open(local, aad); err == nil {
		t.Fatal("right vault could open left envelope")
	}
	plain, err := left.Open(local, aad)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := Wrap(plain, token, aad)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Wrap(plain, token, aad)
	if err != nil || wrapped == again {
		t.Fatal("wrap reused salt and nonce", err)
	}
	salt := func(s model.Secret) []byte {
		b, err := decodeEnvelope(s, wrapPrefix, saltSize+nonceSize+16)
		if err != nil {
			t.Fatal(err)
		}
		return b[:saltSize]
	}
	if bytes.Equal(salt(wrapped), salt(again)) {
		t.Fatal("wrap reused salt")
	}
	wire, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	var received model.Secret
	if err := json.Unmarshal(wire, &received); err != nil || received != wrapped {
		t.Fatal("wrapped secret did not survive JSON", err)
	}
	unwrapped, err := Unwrap(received, token, aad)
	if err != nil || !bytes.Equal(unwrapped, start) {
		t.Fatal("could not unwrap", err)
	}
	atRight, err := right.Seal(unwrapped, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := right.Open(atRight, aad)
	if err != nil || !bytes.Equal(got, start) {
		t.Fatal("right vault lost plaintext", err)
	}
	b, err := decodeEnvelope(wrapped, wrapPrefix, saltSize+nonceSize+16)
	if err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	changed := model.Secret(wrapPrefix + base64.StdEncoding.EncodeToString(b))
	for _, tc := range []struct {
		secret model.Secret
		token  []byte
		aad    string
	}{{wrapped, []byte("different token"), aad}, {wrapped, token, model.AADTLSKey},
		{local, token, aad}, {wrapped, nil, aad}, {changed, token, aad}} {
		if _, err := Unwrap(tc.secret, tc.token, tc.aad); err != errEnvelope {
			t.Fatal("expected opaque unwrap error", err)
		}
	}
	if _, err := Wrap(start, nil, aad); err == nil {
		t.Fatal("accepted empty cluster token")
	}
}
