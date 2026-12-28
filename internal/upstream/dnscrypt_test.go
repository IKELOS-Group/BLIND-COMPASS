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
		s, err := sealQuery(&cert{es: es, publicKey: key, raw: make([]byte, pqCertLen)}, make([]byte, 100), "udp", true)
		if err != nil {
			t.Fatal(err)
		}
		// 1420 MTU less IPv4, UDP and relay headers.
		if n := len(s.packet); n > 1420-20-8-28 {
			t.Errorf("es %d: %d bytes", es, n)
		}
		s, err = sealQuery(&cert{es: es, publicKey: key, raw: make([]byte, pqCertLen)}, make([]byte, 100), "tcp", true)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(s.packet); n != relayedTCPQuery {
			t.Errorf("es %d over relayed TCP: %d bytes", es, n)
		}
	}
}
