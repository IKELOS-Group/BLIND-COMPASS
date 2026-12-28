package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

type ServerOptions struct {
	ReadTimeout          time.Duration
	IdleTimeout          time.Duration
	MaxTCPConnections    int
	MaxConcurrentQueries int
}

// Server owns its DNS sockets. One server-wide budget covers all listeners.
type Server struct {
	handler model.QueryHandler
	options ServerOptions
	conns   chan struct{}
	queries chan struct{}

	mu        sync.Mutex
	listeners map[string]*listener
	draining  sync.WaitGroup
	closed    bool
}

type listener struct {
	config model.ListenerConfig
	name   atomic.Pointer[string]
	udp    net.PacketConn
	tcp    net.Listener
	wg     sync.WaitGroup

	mu       sync.Mutex
	stopping bool
	clients  map[net.Conn]struct{}
}

func NewServer(handler model.QueryHandler, opts ServerOptions) *Server {
	if opts.ReadTimeout <= 0 {
		opts.ReadTimeout = 5 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Second
	}
	if opts.MaxTCPConnections <= 0 {
		opts.MaxTCPConnections = 256
	}
	if opts.MaxConcurrentQueries <= 0 {
		opts.MaxConcurrentQueries = 1024
	}
	return &Server{
		handler: handler, options: opts, listeners: make(map[string]*listener),
		conns: make(chan struct{}, opts.MaxTCPConnections), queries: make(chan struct{}, opts.MaxConcurrentQueries),
	}
}

// Serve starts serving one or both pre-opened sockets, taking ownership on
// success. Apply keeps the sockets when the name and address are unchanged.
func (s *Server) Serve(name string, udp net.PacketConn, tcp net.Listener) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if name == "" || (udp == nil && tcp == nil) {
		return errors.New("DNS listener name and at least one socket are required")
	}
	if s.listeners[name] != nil {
		return fmt.Errorf("DNS listener %q already exists", name)
	}
	var addr string
	if tcp != nil {
		addr = tcp.Addr().String()
	} else {
		addr = udp.LocalAddr().String()
	}
	l := newListener(model.ListenerConfig{Name: name, Protocol: model.ProtoDNS, Address: addr}, udp, tcp)
	s.listeners[name] = l
	s.start(l)
	return nil
}

func newListener(cfg model.ListenerConfig, udp net.PacketConn, tcp net.Listener) *listener {
	l := &listener{config: cfg, udp: udp, tcp: tcp, clients: make(map[net.Conn]struct{})}
	l.name.Store(&cfg.Name)
	return l
}

// Apply installs the plain DNS listeners in configs. If any bind fails the old
// sockets stay in service. Unchanged endpoints keep their existing connections.
func (s *Server) Apply(configs []model.ListenerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	next := make(map[string]*listener)
	addresses := make(map[string]bool)
	reused := make(map[*listener]model.ListenerConfig)
	var opened []*listener
	installed := false
	defer func() {
		if !installed {
			for _, l := range opened {
				l.closeSockets()
			}
		}
	}()
	for _, cfg := range configs {
		if cfg.Protocol != model.ProtoDNS {
			continue
		}
		if cfg.Name == "" || next[cfg.Name] != nil {
			return fmt.Errorf("empty or duplicate DNS listener name %q", cfg.Name)
		}
		addr, err := netip.ParseAddrPort(cfg.Address)
		if err != nil {
			return fmt.Errorf("DNS listener %q: %w", cfg.Name, err)
		}
		cfg.Address = addr.String()
		if addr.Port() != 0 && addresses[cfg.Address] {
			return fmt.Errorf("duplicate DNS listener address %s", cfg.Address)
		}
		addresses[cfg.Address] = true

		if l := s.listeners[cfg.Name]; l != nil && l.config.Address == cfg.Address {
			next[cfg.Name], reused[l] = l, cfg
			continue
		}
		if addr.Port() != 0 {
			for _, l := range s.listeners {
				if l.config.Address == cfg.Address {
					next[cfg.Name], reused[l] = l, cfg
					break
				}
			}
			if next[cfg.Name] != nil {
				continue
			}
		}
		l, err := openListener(cfg)
		if err != nil {
			return err
		}
		next[cfg.Name] = l
		opened = append(opened, l)
	}

	for l, cfg := range reused {
		l.config = cfg
		l.name.Store(&cfg.Name)
	}
	for _, l := range opened {
		s.start(l)
	}
	for _, l := range s.listeners {
		if _, keep := reused[l]; !keep {
			l.stop()
			s.draining.Go(l.wait)
		}
	}
	s.listeners = next
	installed = true
	return nil
}

func openListener(cfg model.ListenerConfig) (*listener, error) {
	addr := netip.MustParseAddrPort(cfg.Address)
	l, err := openPair(cfg, addr)
	// With port 0 the free TCP port may be taken for UDP; ask for another.
	for i := 0; i < 10 && addr.Port() == 0 && errors.Is(err, syscall.EADDRINUSE); i++ {
		l, err = openPair(cfg, addr)
	}
	return l, err
}

func openPair(cfg model.ListenerConfig, addr netip.AddrPort) (*listener, error) {
	family := "6"
	if addr.Addr().Is4() {
		family = "4"
	}
	tcp, err := net.Listen("tcp"+family, cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("listen TCP for %q: %w", cfg.Name, err)
	}
	udp, err := net.ListenPacket("udp"+family, tcp.Addr().String())
	if err != nil {
		tcp.Close()
		return nil, fmt.Errorf("listen UDP for %q: %w", cfg.Name, err)
	}
	return newListener(cfg, udp, tcp), nil
}

// Addr returns the current bound address for a named UDP or TCP listener.
func (s *Server) Addr(name, transport string) net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.listeners[name]; l != nil {
		switch {
		case transport == "udp" && l.udp != nil:
			return l.udp.LocalAddr()
		case transport == "tcp" && l.tcp != nil:
			return l.tcp.Addr()
		}
	}
	return nil
}

func (s *Server) start(l *listener) {
	if l.udp != nil {
		l.wg.Go(func() { s.serveUDP(l) })
	}
	if l.tcp != nil {
		l.wg.Go(func() { s.serveTCP(l) })
	}
}

func (s *Server) serveUDP(l *listener) {
	buf := make([]byte, dns.MaxMsgSize)
	for {
		n, addr, err := l.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		l.mu.Lock()
		if l.stopping {
			l.mu.Unlock()
			return
		}
		if take(s.queries) {
			wire := append([]byte(nil), buf[:n]...)
			l.wg.Go(func() {
				defer func() { <-s.queries }()
				if out := s.answer(l, wire, addr, "udp"); len(out) != 0 {
					_, _ = l.udp.WriteTo(out, addr)
				}
			})
		}
		l.mu.Unlock()
	}
}

func (s *Server) serveTCP(l *listener) {
	for {
		conn, err := l.tcp.Accept()
		if err != nil {
			return
		}
		l.mu.Lock()
		if l.stopping || !take(s.conns) {
			l.mu.Unlock()
			conn.Close()
			continue
		}
		l.clients[conn] = struct{}{}
		l.wg.Go(func() {
			defer func() {
				conn.Close()
				l.mu.Lock()
				delete(l.clients, conn)
				l.mu.Unlock()
				<-s.conns
			}()
			s.serveConn(l, conn)
		})
		l.mu.Unlock()
	}
}

func (s *Server) serveConn(l *listener, conn net.Conn) {
	var prefix [2]byte
	for {
		// Wait for the first byte between queries, then bound the rest of the frame.
		if !l.readDeadline(conn, s.options.IdleTimeout) {
			return
		}
		if _, err := io.ReadFull(conn, prefix[:1]); err != nil {
			return
		}
		if !l.readDeadline(conn, s.options.ReadTimeout) {
			return
		}
		if _, err := io.ReadFull(conn, prefix[1:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(prefix[:])
		if n < 12 {
			return
		}
		wire := make([]byte, n)
		if _, err := io.ReadFull(conn, wire); err != nil {
			return
		}
		l.mu.Lock()
		if l.stopping {
			l.mu.Unlock()
			return
		}
		taken := take(s.queries)
		l.mu.Unlock()
		if !taken {
			continue
		}
		out := s.answer(l, wire, conn.RemoteAddr(), "tcp")
		<-s.queries
		if len(out) == 0 {
			continue
		}
		frame := make([]byte, 2, 2+len(out))
		binary.BigEndian.PutUint16(frame, uint16(len(out)))
		frame = append(frame, out...)
		if err := conn.SetWriteDeadline(time.Now().Add(s.options.ReadTimeout)); err != nil {
			return
		}
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

func (l *listener) readDeadline(conn net.Conn, timeout time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.stopping && conn.SetReadDeadline(time.Now().Add(timeout)) == nil
}

func take(limit chan struct{}) bool {
	select {
	case limit <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) answer(l *listener, wire []byte, client net.Addr, transport string) []byte {
	var in dns.Msg
	if err := in.Unpack(wire); err != nil {
		if len(wire) < 12 || wire[2]&0x80 != 0 {
			return nil
		}
		in.Question = nil
		in.Answer, in.Ns, in.Extra = nil, nil, nil
	}
	if s.handler == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	out, _ := s.handler.Handle(ctx, model.QueryRequest{
		Msg: &in, Listener: *l.name.Load(), Client: clientIP(client), Transport: transport,
	})
	packed, err := PackReply(&in, out, transport)
	if err != nil {
		return nil
	}
	return packed
}

func clientIP(addr net.Addr) netip.Addr {
	switch addr := addr.(type) {
	case *net.UDPAddr:
		return addr.AddrPort().Addr().WithZone("").Unmap()
	case *net.TCPAddr:
		return addr.AddrPort().Addr().WithZone("").Unmap()
	default:
		if addr != nil {
			if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
				return ap.Addr().WithZone("").Unmap()
			}
		}
		return netip.Addr{}
	}
}

// PackReply applies the transport's DNS wire limit. A nil response is silent.
func PackReply(request, response *dns.Msg, transport string) ([]byte, error) {
	if response == nil {
		return nil, nil
	}
	size := dns.MaxMsgSize
	if transport == "udp" {
		size = dns.MinMsgSize
		if request != nil {
			if opt := request.IsEdns0(); opt != nil {
				size = min(maxUDPSize, max(dns.MinMsgSize, int(opt.UDPSize())))
			}
		}
	}
	out := response.Copy()
	out.Truncate(size)
	wire, err := out.Pack()
	if err == nil && len(wire) > size {
		err = errors.New("DNS response exceeds transport limit")
	}
	return wire, err
}

// stop prevents new queries and wakes idle readers while current replies drain.
func (l *listener) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopping = true
	if l.tcp != nil {
		l.tcp.Close()
	}
	now := time.Now()
	for conn := range l.clients {
		if err := conn.SetReadDeadline(now); err != nil {
			conn.Close()
		}
	}
	if l.udp != nil {
		_ = l.udp.SetWriteDeadline(now.Add(queryTimeout))
		if err := l.udp.SetReadDeadline(now); err != nil {
			l.udp.Close()
		}
	}
}

func (l *listener) wait() {
	l.wg.Wait()
	if l.udp != nil {
		l.udp.Close()
	}
}

func (l *listener) closeSockets() {
	if l.tcp != nil {
		l.tcp.Close()
	}
	if l.udp != nil {
		l.udp.Close()
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for _, l := range s.listeners {
			l.stop()
			s.draining.Go(l.wait)
		}
		clear(s.listeners)
	}
	s.mu.Unlock()
	s.draining.Wait()
	return nil
}
