package ha

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"blind-compass/internal/model"
)

const (
	snapshotPath = "/api/v1/ha/snapshot"
	eventsPath   = "/api/v1/ha/events"
	statusPath   = "/api/v1/ha/status"

	statusLimit = 64 << 10

	timestampHeader = "X-HA-Timestamp"
	nonceHeader     = "X-HA-Nonce"
	signatureHeader = "X-HA-Signature"
	maxSkew         = 60 // seconds
	nonceSize       = 24
	replayBucket    = "ha-replay"
)

var encoding = base64.RawURLEncoding.Strict()

type protocol struct {
	token      []byte
	requestKey []byte
}

func newProtocol(token []byte) protocol {
	key, _ := hkdf.Key(sha256.New, token, nil, "blind-compass/ha/v1/request", 32)
	return protocol{token: token, requestKey: key}
}

func (p protocol) mac(method, target, timestamp, nonce string) []byte {
	h := hmac.New(sha256.New, p.requestKey)
	fmt.Fprintf(h, "%s\n%s\n%s\n%s", method, target, timestamp, nonce)
	return h.Sum(nil)
}

func (p protocol) requestCipher(nonce []byte) cipher.AEAD {
	key, _ := hkdf.Key(sha256.New, p.token, nonce, "blind-compass/ha/v1/request-body", 32)
	defer clear(key)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCMWithRandomNonce(block)
	return aead
}

func (p protocol) responseCipher(nonce []byte) cipher.AEAD {
	key, _ := hkdf.Key(sha256.New, p.token, nonce, "blind-compass/ha/v1/response", 32)
	defer clear(key)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCMWithRandomNonce(block)
	return aead
}

func (p protocol) sign(r *http.Request) cipher.AEAD {
	var nonce [nonceSize]byte
	rand.Read(nonce[:])
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	encoded := encoding.EncodeToString(nonce[:])
	r.Header.Set(timestampHeader, stamp)
	r.Header.Set(nonceHeader, encoded)
	r.Header.Set(signatureHeader, encoding.EncodeToString(p.mac(r.Method, r.URL.RequestURI(), stamp, encoded)))
	return p.responseCipher(nonce[:])
}

func (p protocol) sealRequest(r *http.Request, path string, plain []byte) cipher.AEAD {
	var nonce [nonceSize]byte
	rand.Read(nonce[:])
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	encoded := encoding.EncodeToString(nonce[:])
	r.Header.Set(timestampHeader, stamp)
	r.Header.Set(nonceHeader, encoded)
	r.Header.Set(signatureHeader, encoding.EncodeToString(p.mac(r.Method, r.URL.RequestURI(), stamp, encoded)))
	sealed := p.requestCipher(nonce[:]).Seal(nil, nil, plain, requestAAD(path))
	r.Body = io.NopCloser(bytes.NewReader(sealed))
	r.ContentLength = int64(len(sealed))
	r.Header.Set("Content-Type", "application/octet-stream")
	return p.responseCipher(nonce[:])
}

func (p protocol) verify(r *http.Request, now int64) (string, []byte, int64, bool) {
	stamp, encoded := r.Header.Get(timestampHeader), r.Header.Get(nonceHeader)
	sig := r.Header.Get(signatureHeader)
	if len(encoded) != encoding.EncodedLen(nonceSize) || len(sig) != encoding.EncodedLen(sha256.Size) {
		return "", nil, 0, false
	}
	timestamp, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || timestamp < now-maxSkew || timestamp > now+maxSkew {
		return "", nil, 0, false
	}
	nonce, err := encoding.DecodeString(encoded)
	if err != nil {
		return "", nil, 0, false
	}
	signature, err := encoding.DecodeString(sig)
	if err != nil || !hmac.Equal(signature, p.mac(r.Method, r.URL.RequestURI(), stamp, encoded)) {
		return "", nil, 0, false
	}
	return encoded, nonce, timestamp + maxSkew, true
}

// Authentication persists accepted nonces until their signatures expire,
// including across primary restarts. Failed attempts are limited per host.
type authenticator struct {
	protocol
	store model.ConfigStore

	mu       sync.Mutex
	nonces   map[string]int64
	failures map[string]int
	second   int64
}

func (a *authenticator) authenticate(r *http.Request) (cipher.AEAD, cipher.AEAD, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().Unix()
	if now != a.second {
		a.second = now
		clear(a.failures)
		for nonce, expiry := range a.nonces {
			if expiry < now {
				if err := a.store.KVDelete(r.Context(), replayBucket, nonce); err != nil {
					a.second = 0 // retry cleanup on the next request
					return nil, nil, http.StatusServiceUnavailable
				}
				delete(a.nonces, nonce)
			}
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if _, ok := a.failures[host]; !ok && len(a.failures) >= 1024 {
		host = ""
	}
	if a.failures[host] >= 8 {
		return nil, nil, http.StatusTooManyRequests
	}
	encoded, nonce, expiry, valid := a.verify(r, now)
	if _, replay := a.nonces[encoded]; !valid || replay {
		a.failures[host]++
		return nil, nil, http.StatusUnauthorized
	}
	if len(a.nonces) >= 16384 {
		return nil, nil, http.StatusServiceUnavailable
	}
	stored := binary.BigEndian.AppendUint64(nil, uint64(expiry))
	if err := a.store.KVPut(r.Context(), replayBucket, encoded, stored); err != nil {
		return nil, nil, http.StatusServiceUnavailable
	}
	a.nonces[encoded] = expiry
	return a.requestCipher(nonce), a.responseCipher(nonce), http.StatusOK
}

func replayNonces(stored map[string][]byte) (map[string]int64, error) {
	nonces := make(map[string]int64, len(stored))
	for nonce, expiry := range stored {
		if len(expiry) != 8 {
			return nil, errors.New("invalid HA replay state")
		}
		nonces[nonce] = int64(binary.BigEndian.Uint64(expiry))
	}
	return nonces, nil
}

func requestAAD(path string) []byte {
	return []byte(path)
}

func responseAAD(path string, sequence uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(path), sequence)
}

func openSealed(body io.Reader, limit int64, aead cipher.AEAD, aad []byte) ([]byte, error) {
	sealed, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(sealed)) > limit {
		return nil, errors.New("HA payload exceeds the size limit")
	}
	plain, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, errors.New("could not authenticate HA payload")
	}
	return plain, nil
}
