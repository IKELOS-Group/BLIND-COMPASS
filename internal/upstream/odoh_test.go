package upstream

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func odohTestConfig(t *testing.T, version uint16, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD) ([]byte, []byte) {
	t.Helper()
	pk, sk, err := kem.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	public, err := pk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	private, err := sk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	contents := binary.BigEndian.AppendUint16(nil, uint16(kem))
	contents = binary.BigEndian.AppendUint16(contents, uint16(kdf))
	contents = binary.BigEndian.AppendUint16(contents, uint16(aead))
	return appendField(binary.BigEndian.AppendUint16(nil, version), appendField(contents, public)), private
}

func TestODoHConfigAllowList(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		kem     hpke.KEM
		kdf     hpke.KDF
		aead    hpke.AEAD
	}{
		{"P-384", 1, hpke.KEM_P384_HKDF_SHA384, odohKDF, odohAES128},
		{"P-521", 1, hpke.KEM_P521_HKDF_SHA512, odohKDF, odohAES128},
		{"X448", 1, hpke.KEM_X448_HKDF_SHA512, odohKDF, odohAES128},
		{"hybrid", 1, hpke.KEM_XWING, odohKDF, odohAES128},
		{"draft hybrid", 1, hpke.KEM_X25519_KYBER768_DRAFT00, odohKDF, odohAES128},
		{"different KDF", 1, odohKEMX25519, hpke.KDF_HKDF_SHA512, odohAES128},
		{"different version", 2, odohKEMX25519, odohKDF, odohAES128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocked, _ := odohTestConfig(t, tc.version, tc.kem, tc.kdf, tc.aead)
			if _, err := parseODoHConfigs(appendField(nil, blocked)); err == nil {
				t.Fatalf("accepted %s", tc.name)
			}
			allowed, _ := odohTestConfig(t, 1, odohKEMP256, odohKDF, odohAES256)
			config, err := parseODoHConfigs(appendField(nil, append(blocked, allowed...)))
			if err != nil {
				t.Fatal(err)
			}
			if k, d, a := config.suite.Params(); k != odohKEMP256 || d != odohKDF || a != odohAES256 {
				t.Fatalf("selected %v %v %v instead of the second config", k, d, a)
			}
		})
	}
	for _, kem := range []hpke.KEM{odohKEMX25519, odohKEMP256} {
		for _, aead := range []hpke.AEAD{odohAES128, odohAES256, odohChaCha20} {
			entry, _ := odohTestConfig(t, 1, kem, odohKDF, aead)
			if _, err := parseODoHConfigs(appendField(nil, entry)); err != nil {
				t.Errorf("KEM %v and AEAD %v: %v", kem, aead, err)
			}
		}
	}
}

func TestODoHQueryPadding(t *testing.T) {
	entry, private := odohTestConfig(t, 1, odohKEMX25519, odohKDF, odohAES128)
	cfg, err := parseODoHConfigs(appendField(nil, entry))
	if err != nil {
		t.Fatal(err)
	}
	kem, _, _ := cfg.suite.Params()
	sk, err := kem.Scheme().UnmarshalBinaryPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{17, 127, 128, 129, 256, 393} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			query := bytes.Repeat([]byte{23}, size)
			wire, _, err := cfg.seal(query)
			if err != nil {
				t.Fatal(err)
			}
			r := &fieldReader{b: wire}
			typ := r.take(1)
			keyID, encrypted := r.field(), r.field()
			receiver, err := cfg.suite.NewReceiver(sk, []byte("odoh query"))
			if err != nil {
				t.Fatal(err)
			}
			encSize := kem.Scheme().CiphertextSize()
			opener, err := receiver.Setup(encrypted[:encSize])
			if err != nil {
				t.Fatal(err)
			}
			plain, err := opener.Open(encrypted[encSize:], appendField(bytes.Clone(typ), keyID))
			if err != nil {
				t.Fatal(err)
			}
			p := &fieldReader{b: plain}
			got, pad := p.field(), p.field()
			if p.bad || len(p.b) != 0 || !bytes.Equal(got, query) ||
				(len(got)+len(pad))%odohPadBlock != 0 || len(pad) >= odohPadBlock ||
				!bytes.Equal(pad, make([]byte, len(pad))) {
				t.Fatalf("query size %d padded to %d", len(got), len(got)+len(pad))
			}
		})
	}
}
