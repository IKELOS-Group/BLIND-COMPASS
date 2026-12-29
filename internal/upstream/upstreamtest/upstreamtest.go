// Package upstreamtest provides mock upstream servers for tests. They serve on
// listeners and dial with functions supplied by the caller, so they work on
// loopback sockets and on userspace netstacks alike.
package upstreamtest

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"blind-compass/internal/model"
)

// DialFunc opens the onward connection of a relay.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Faults injects failures. The zero value behaves well.
type Faults struct {
	Delay time.Duration
	// DropEvery drops every Nth DNSCrypt query (1 drops all of them).
	DropEvery int
	// ZeroTruncatedID clears the ID of a DNSCrypt resolver's truncated UDP
	// stub, as some real resolvers do.
	ZeroTruncatedID bool
	// Mangle rewrites a reply before it is sent.
	Mangle func([]byte) []byte
}

type faults struct {
	mu   sync.Mutex
	f    Faults
	seen int
}

// SetFaults replaces the injected failures.
func (f *faults) SetFaults(v Faults) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.f, f.seen = v, 0
}

// next returns the faults for one query and whether to drop it.
func (f *faults) next() (Faults, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen++
	return f.f, f.f.DropEvery > 0 && f.seen%f.f.DropEvery == 0
}

// stamp builds an sdns:// string; props is omitted for DNSCrypt relays.
func stamp(proto byte, fields ...[]byte) string {
	b := []byte{proto}
	if proto != 0x81 {
		b = binary.LittleEndian.AppendUint64(b, 7)
	}
	for _, f := range fields {
		b = append(append(b, byte(len(f))), f...)
	}
	return "sdns://" + base64.RawURLEncoding.EncodeToString(b)
}

// DNSCryptStamp names a resolver at ip:port.
func DNSCryptStamp(addr string, providerKey []byte, providerName string) string {
	return stamp(0x01, []byte(addr), providerKey, []byte(providerName))
}

// RelayStamp names an Anonymized DNSCrypt relay at ip:port.
func RelayStamp(addr string) string { return stamp(0x81, []byte(addr)) }

// ODoHTargetStamp names an ODoH target.
func ODoHTargetStamp(host, path string) string { return stamp(0x05, []byte(host), []byte(path)) }

// ODoHRelayStamp names an ODoH relay; addr may be empty.
func ODoHRelayStamp(addr, host, path string) string {
	return stamp(0x85, []byte(addr), nil, []byte(host), []byte(path))
}

// DoHStamp names a DoH resolver; addr may be empty.
func DoHStamp(addr, host, path string) string {
	return stamp(0x02, []byte(addr), nil, []byte(host), []byte(path))
}

// server owns the goroutines and connections of one mock.
type server struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	closers []io.Closer
	wg      sync.WaitGroup
}

func (s *server) init() { s.ctx, s.cancel = context.WithCancel(context.Background()) }

func (s *server) goTracked(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		f()
	}()
}

// serve reads datagrams from pc and framed messages from l; either may be nil.
// handle returns the reply, or nil to stay silent.
func (s *server) serve(pc net.PacketConn, l net.Listener, handle func(network string, msg []byte) []byte) {
	s.mu.Lock()
	if pc != nil {
		s.closers = append(s.closers, pc)
	}
	if l != nil {
		s.closers = append(s.closers, l)
	}
	s.mu.Unlock()
	if pc != nil {
		s.goTracked(func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				msg := append([]byte(nil), buf[:n]...)
				s.goTracked(func() {
					if r := handle("udp", msg); r != nil {
						pc.WriteTo(r, from)
					}
				})
			}
		})
	}
	if l != nil {
		s.goTracked(func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				s.goTracked(func() {
					defer c.Close()
					defer context.AfterFunc(s.ctx, func() { c.Close() })()
					msg, err := readFrame(c)
					if err != nil {
						return
					}
					if r := handle("tcp", msg); r != nil {
						writeFrame(c, r)
					}
				})
			}
		})
	}
}

// Close stops the mock and waits for its goroutines.
func (s *server) Close() {
	s.mu.Lock()
	s.cancel()
	closers := s.closers
	s.mu.Unlock()
	for _, c := range closers {
		c.Close()
	}
	s.wg.Wait()
}

func (s *server) sleep(d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-s.ctx.Done():
		return false
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeFrame(w io.Writer, b []byte) error {
	if len(b) > 65535 {
		return errors.New("frame too large")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// FixtureASN assigns each IPv4 fixture address its own ASN.
func FixtureASN(addr netip.Addr) (uint32, bool) {
	if !addr.Is4() {
		return 0, false
	}
	a := addr.As4()
	asn := binary.BigEndian.Uint32(a[:])
	return asn, asn != 0
}

// AlternateOperator represents a separate logical operator at the same mock
// listener in tests that need both routes to exercise the same wire fixture.
func AlternateOperator(h model.HopStamp) model.HopStamp {
	h.Name += "-backup"
	h.Operator += "-backup"
	return h
}
