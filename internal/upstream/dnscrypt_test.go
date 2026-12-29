package upstream

import (
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

func TestRelayedUDPQueryFitsTunnelMTU(t *testing.T) {
	_, pk, err := xwing.GenerateKeyPairPacked(nil)
	if err != nil {
		t.Fatal(err)
	}
	x25519 := make([]byte, 32)
	x25519[0] = 9
	for es, key := range map[uint16][]byte{esXChaCha20: x25519, esXWing: pk} {
		var s *sealedQuery
		// Behind a relay over IPv6: the MTU less IPv6, UDP and relay headers.
		for _, mtu := range []int{1420, 1280} {
			s, err = sealQuery(&cert{es: es, publicKey: key, raw: make([]byte, pqCertLen)}, make([]byte, 100), "udp", true, mtu)
			if err != nil {
				t.Fatal(err)
			}
			// A post-quantum query is too large for the smallest MTU on its own.
			if n := len(s.packet); n > mtu-40-8-28 && (mtu == 1420 || es != esXWing) {
				t.Errorf("es %d, MTU %d: %d bytes", es, mtu, n)
			}
		}
		s, err = sealQuery(&cert{es: es, publicKey: key, raw: make([]byte, pqCertLen)}, make([]byte, 100), "tcp", true, 1420)
		if err != nil {
			t.Fatal(err)
		}
		// The protocol caps a query at 4096 bytes.
		if n := len(s.packet); n != 4096 {
			t.Errorf("es %d over relayed TCP: %d bytes", es, n)
		}
	}
}
