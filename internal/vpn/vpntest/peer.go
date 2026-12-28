// Package vpntest runs in-process WireGuard servers on 127.0.0.1 for tests.
package vpntest

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"blind-compass/internal/model"
)

// Peer is a WireGuard server with its own netstack.
type Peer struct {
	// Net is the server side of the tunnel; attach listeners to it.
	Net *netstack.Net

	t        testing.TB
	addrs    []netip.Addr
	bind     *Bind
	dev      *device.Device
	public   string
	endpoint string

	mu      sync.Mutex
	clients int
}

// DefaultAddr is a Peer's in-tunnel address when none is given.
var DefaultAddr = netip.MustParseAddr("10.99.0.1")

// NewPeer starts a server holding addrs (DefaultAddr if none) and stops it
// when the test ends. Clients route everything to it.
func NewPeer(t testing.TB, addrs ...netip.Addr) *Peer {
	t.Helper()
	if len(addrs) == 0 {
		addrs = []netip.Addr{DefaultAddr}
	}
	tunDev, stack, err := netstack.CreateNetTUN(addrs, nil, 1420)
	if err != nil {
		t.Fatalf("vpntest: netstack: %v", err)
	}
	p := &Peer{Net: stack, t: t, addrs: addrs, bind: &Bind{}}
	p.dev = device.NewDevice(tunDev, p.bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(func() {
		// Let netstack finish sending: closing it mid-send panics.
		_ = p.dev.Down()
		time.Sleep(20 * time.Millisecond)
		p.dev.Close()
	})
	private, public := keypair(t)
	p.public = base64.StdEncoding.EncodeToString(public)
	p.ipc("private_key=" + hex.EncodeToString(private) + "\n")
	if err := p.dev.Up(); err != nil {
		t.Fatalf("vpntest: up: %v", err)
	}
	conf, err := p.dev.IpcGet()
	if err != nil {
		t.Fatalf("vpntest: ipc get: %v", err)
	}
	for line := range strings.Lines(conf) {
		if port, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); ok {
			p.endpoint = "127.0.0.1:" + port
		}
	}
	return p
}

// Addr is the first in-tunnel address.
func (p *Peer) Addr() netip.Addr { return p.addrs[0] }

// Endpoint is the server's UDP address on loopback.
func (p *Peer) Endpoint() string { return p.endpoint }

// PublicKey is the server's WireGuard public key in base64.
func (p *Peer) PublicKey() string { return p.public }

// Profile registers a new client and returns its profile. Additional peers
// can accept the same client key and address.
func (p *Peer) Profile(name string, additional ...*Peer) model.WireGuardProfile {
	p.t.Helper()
	p.mu.Lock()
	p.clients++
	ip := netip.AddrFrom4([4]byte{10, 98, byte(p.clients >> 8), byte(p.clients)})
	p.mu.Unlock()
	private, public := keypair(p.t)
	peer := fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(public), ip)
	p.ipc(peer)
	for _, other := range additional {
		other.ipc(peer)
	}
	return model.WireGuardProfile{
		Name:       name,
		Operator:   "test-" + name,
		PrivateKey: Seal([]byte(base64.StdEncoding.EncodeToString(private)), model.AADWireGuardPrivateKey),
		PublicKey:  p.public,
		Endpoint:   p.endpoint,
		Addresses:  []string{ip.String() + "/32"},
	}
}

// Stop simulates an outage: the server silently drops all packets.
func (p *Peer) Stop() { p.bind.drop.Store(true) }

// Start ends the outage.
func (p *Peer) Start() { p.bind.drop.Store(false) }

func (p *Peer) ipc(conf string) {
	p.t.Helper()
	if err := p.dev.IpcSet(conf); err != nil {
		p.t.Fatalf("vpntest: ipc set: %v", err)
	}
}

func keypair(t testing.TB) (private, public []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("vpntest: key: %v", err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}
