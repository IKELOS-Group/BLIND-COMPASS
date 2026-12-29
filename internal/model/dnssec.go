package model

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// DNSSECConfig controls local validation of upstream answers.
type DNSSECConfig struct {
	// Validate is on when omitted.
	Validate *bool `yaml:"validate" json:"validate"`
	// NegativeTrustAnchors are domains below which nothing is validated.
	NegativeTrustAnchors []string `yaml:"negative_trust_anchors,omitempty" json:"negative_trust_anchors,omitempty"`
	// TrustAnchors are DS records that replace the built-in root anchors.
	TrustAnchors []string `yaml:"trust_anchors,omitempty" json:"trust_anchors,omitempty"`
}

// Enabled reports whether answers are validated.
func (c DNSSECConfig) Enabled() bool { return c.Validate == nil || *c.Validate }

// Clone returns a deep copy.
func (c DNSSECConfig) Clone() DNSSECConfig {
	if c.Validate != nil {
		v := *c.Validate
		c.Validate = &v
	}
	c.NegativeTrustAnchors = slices.Clone(c.NegativeTrustAnchors)
	c.TrustAnchors = slices.Clone(c.TrustAnchors)
	return c
}

// ParseTrustAnchor reads a DS record in presentation format, such as
// ". IN DS 20326 8 2 E06D...".
func ParseTrustAnchor(s string) (*dns.DS, error) {
	// A relative owner or an $INCLUDE has no meaning here.
	if strings.ContainsAny(s, "\r\n") || strings.HasPrefix(strings.TrimSpace(s), "$") {
		return nil, errors.New("must be one DS record")
	}
	rr, err := dns.NewRR(s)
	if err != nil {
		return nil, errors.New("must be a DS record in presentation format")
	}
	ds, ok := rr.(*dns.DS)
	if !ok || ds.Hdr.Class != dns.ClassINET {
		return nil, errors.New("must be a DS record of class IN")
	}
	want := map[uint8]int{dns.SHA1: 20, dns.SHA256: 32, dns.SHA384: 48}[ds.DigestType]
	digest, err := hex.DecodeString(ds.Digest)
	if err != nil || want == 0 || len(digest) != want {
		return nil, errors.New("has an unsupported digest type or a malformed digest")
	}
	switch ds.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return ds, nil
	}
	return nil, errors.New("uses an unsupported algorithm")
}
