package vpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"blind-compass/internal/model"
)

var errTunnelClosed = errors.New("tunnel is closed")

// parseTarget accepts only literal ip:port, so no name can reach a resolver.
func parseTarget(network, address string) (netip.AddrPort, error) {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported network %q", network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("address must be a literal ip:port")
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if last := network[len(network)-1]; (last == '4' && !ap.Addr().Is4()) || (last == '6' && !ap.Addr().Is6()) {
		return netip.AddrPort{}, fmt.Errorf("address family does not match network %q", network)
	}
	return ap, nil
}

// idleTun notes when the stack last emitted a packet, so Close can wait for
// netstack to go quiet: closing it mid-send panics inside netstack.
type idleTun struct {
	tun.Device
	lastRead atomic.Int64
}

func (t *idleTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	t.lastRead.Store(time.Now().UnixNano())
	return n, err
}

// tunnel is one WireGuard device with a private in-memory netstack.
type tunnel struct {
	info      model.TunnelInfo
	dev       *device.Device
	tun       *idleTun
	net       *netstack.Net
	keepalive time.Duration

	ctx    context.Context // cancelled by Close to abort dials
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	conns   map[interface{ Close() error }]struct{}
	dialing sync.WaitGroup
	done    chan struct{}
}

// newTunnel brings up a device for p. key and psk are raw key bytes owned by
// the caller.
func newTunnel(info model.TunnelInfo, p model.WireGuardProfile, key, psk []byte, bind conn.Bind) (*tunnel, error) {
	addrs, err := parseAddresses(p.Addresses)
	if err != nil {
		return nil, err
	}
	endpoint, err := parseEndpoint(p.Endpoint)
	if err != nil {
		return nil, err
	}
	public, err := base64.StdEncoding.DecodeString(p.PublicKey)
	if err != nil || len(public) != 32 {
		return nil, errors.New("invalid public key")
	}
	mtu := p.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}
	keepalive := p.PersistentKeepalive
	if keepalive == 0 {
		// A keepalive makes the handshake start without any user traffic.
		keepalive = defaultKeepalive
	}
	allowed := p.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}

	// No DNS servers: the stack can never resolve a name.
	dev, stack, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack: %w", err)
	}
	info.MTU = mtu
	t := &tunnel{
		info:      info,
		tun:       &idleTun{Device: dev},
		net:       stack,
		keepalive: time.Duration(keepalive) * time.Second,
		conns:     map[interface{ Close() error }]struct{}{},
		done:      make(chan struct{}),
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.dev = device.NewDevice(t.tun, bind, device.NewLogger(device.LogLevelSilent, ""))

	// Built in one pre-sized buffer so it can be wiped afterwards.
	conf := make([]byte, 0, 512+64*len(allowed))
	line := func(k, v string) { conf = append(append(append(append(conf, k...), '='), v...), '\n') }
	secret := func(k string, v []byte) {
		conf = append(append(conf, k...), '=')
		conf = append(hex.AppendEncode(conf, v), '\n')
	}
	secret("private_key", key)
	secret("public_key", public)
	if len(psk) > 0 {
		secret("preshared_key", psk)
	}
	line("endpoint", endpoint.String())
	line("persistent_keepalive_interval", strconv.Itoa(keepalive))
	for _, a := range allowed {
		line("allowed_ip", a)
	}
	defer clear(conf[:cap(conf)])
	if err := t.dev.IpcSetOperation(bytes.NewReader(conf)); err != nil {
		t.Close()
		return nil, fmt.Errorf("configure device: %w", err)
	}
	if err := t.dev.Up(); err != nil {
		t.Close()
		return nil, fmt.Errorf("start device: %w", err)
	}
	return t, nil
}

type wgStats struct {
	handshake time.Time
	rx, tx    uint64
}

func (t *tunnel) stats() (wgStats, error) {
	var s wgStats
	var buf bytes.Buffer
	buf.Grow(1024)
	// The dump includes the private key; wipe it.
	defer func() { clear(buf.Bytes()) }()
	if err := t.dev.IpcGetOperation(&buf); err != nil {
		return s, fmt.Errorf("read device state: %w", err)
	}
	var sec, nsec int64
	sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	for sc.Scan() {
		k, v, _ := bytes.Cut(sc.Bytes(), []byte("="))
		var dst *int64
		switch string(k) {
		case "last_handshake_time_sec":
			dst = &sec
		case "last_handshake_time_nsec":
			dst = &nsec
		case "rx_bytes":
			s.rx, _ = strconv.ParseUint(string(v), 10, 64)
		case "tx_bytes":
			s.tx, _ = strconv.ParseUint(string(v), 10, 64)
		}
		if dst != nil {
			*dst, _ = strconv.ParseInt(string(v), 10, 64)
		}
	}
	if sec != 0 || nsec != 0 {
		s.handshake = time.Unix(sec, nsec)
	}
	return s, sc.Err()
}

// awaitHandshake returns once the peer has completed a handshake.
func (t *tunnel) awaitHandshake(ctx context.Context) error {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		s, err := t.stats()
		if err != nil {
			return err
		}
		if !s.handshake.IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no handshake: %w", context.Cause(ctx))
		case <-tick.C:
		}
	}
}

func (t *tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := parseTarget(network, address)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errTunnelClosed
	}
	t.dialing.Add(1)
	t.mu.Unlock()
	defer t.dialing.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(t.ctx, cancel)()

	var c net.Conn
	if strings.HasPrefix(network, "tcp") {
		raw, err := t.net.DialContextTCPAddrPort(ctx, ap)
		if err != nil {
			return nil, err
		}
		tc := &tcpConn{TCPConn: raw}
		tc.forget = func() { t.forget(tc) }
		c = tc
	} else {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := t.net.DialUDPAddrPort(netip.AddrPort{}, ap)
		if err != nil {
			return nil, err
		}
		uc := &udpConn{UDPConn: raw}
		uc.forget = func() { t.forget(uc) }
		c = uc
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		// Close is waiting on dialing and has not collected conns yet, but
		// this one must not outlive it.
		if tc, ok := c.(*tcpConn); ok {
			tc.TCPConn.Close()
		} else {
			c.(*udpConn).UDPConn.Close()
		}
		return nil, errTunnelClosed
	}
	t.conns[c] = struct{}{}
	return c, nil
}

func (t *tunnel) Info() model.TunnelInfo { return t.info }

func (t *tunnel) forget(c interface{ Close() error }) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

// Close closes every conn before the device and netstack. It is safe to call
// more than once; every call returns only when the tunnel is gone.
func (t *tunnel) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		<-t.done
		return
	}
	t.closed = true
	t.mu.Unlock()
	defer close(t.done)

	t.cancel()
	t.dialing.Wait()
	t.mu.Lock()
	conns := t.conns
	t.conns = nil
	t.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
	t.settle() // let FINs leave through the live device
	_ = t.dev.Down()
	t.settle()
	// Drop the static key before the device is discarded.
	_ = t.dev.IpcSet("private_key=" + strings.Repeat("0", 64) + "\n")
	t.dev.Close()
}

// settle waits for the stack to stop emitting packets, within a bound.
func (t *tunnel) settle() {
	const quiet, limit = 20 * time.Millisecond, 250 * time.Millisecond
	start := time.Now()
	for {
		time.Sleep(quiet / 4)
		last := time.Unix(0, t.tun.lastRead.Load())
		if now := time.Now(); (now.Sub(start) >= quiet && now.Sub(last) >= quiet) || now.Sub(start) >= limit {
			return
		}
	}
}

// The wrappers embed the concrete gonet types so that UDP conns remain
// net.PacketConn (DNS libraries pick framing by that) and TCP keeps CloseWrite.
type tcpConn struct {
	*gonet.TCPConn
	forget func()
}

type udpConn struct {
	*gonet.UDPConn
	forget func()
}

func (c *tcpConn) Close() error { c.forget(); return c.TCPConn.Close() }
func (c *udpConn) Close() error { c.forget(); return c.UDPConn.Close() }
