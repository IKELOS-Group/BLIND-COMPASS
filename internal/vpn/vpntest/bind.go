package vpntest

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// Bind is a WireGuard UDP bind that only ever uses 127.0.0.1.
type Bind struct {
	mu            sync.Mutex
	c             *net.UDPConn
	drop          atomic.Bool
	aliasLoopback bool
}

// NewBind matches vpn.Options.Bind.
func NewBind() conn.Bind { return &Bind{} }

// NewAliasBind routes advertised loopback aliases to listeners on 127.0.0.1.
func NewAliasBind() conn.Bind { return &Bind{aliasLoopback: true} }

type endpoint struct{ ap netip.AddrPort }

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) DstToString() string { return e.ap.String() }
func (e *endpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e *endpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.c = c
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, from, err := c.ReadFromUDPAddrPort(bufs[0])
			if err != nil {
				return 0, err
			}
			if b.drop.Load() {
				continue
			}
			sizes[0], eps[0] = n, &endpoint{from}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	err := b.c.Close()
	b.c = nil
	return err
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	if b.drop.Load() {
		return nil
	}
	addr := ep.(*endpoint).ap
	if b.aliasLoopback {
		addr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), addr.Port())
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, addr); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if !ap.Addr().IsLoopback() {
		return nil, errors.New("vpntest: only loopback endpoints are allowed")
	}
	return &endpoint{ap}, nil
}

func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) BatchSize() int       { return 1 }
