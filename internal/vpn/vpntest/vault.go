package vpntest

import (
	"encoding/base64"
	"errors"
	"strings"

	"blind-compass/internal/model"
)

// Vault is a model.SecretVault that only encodes; it protects nothing.
type Vault struct{}

// Seal wraps plaintext so that Vault.Open accepts it under the same aad.
func Seal(plaintext []byte, aad string) model.Secret {
	return model.Secret(model.SealedPrefix + aad + ":" + base64.StdEncoding.EncodeToString(plaintext))
}

func (Vault) Seal(plaintext []byte, aad string) (model.Secret, error) {
	return Seal(plaintext, aad), nil
}

func (Vault) Open(s model.Secret, aad string) ([]byte, error) {
	enc, ok := strings.CutPrefix(string(s), model.SealedPrefix+aad+":")
	if !ok {
		return nil, errors.New("vpntest: not sealed for this purpose")
	}
	return base64.StdEncoding.DecodeString(enc)
}
