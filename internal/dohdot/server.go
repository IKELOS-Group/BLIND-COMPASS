// Package dohdot serves the DNS pipeline over HTTPS and TLS.
package dohdot

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/tlsmanager"
)

type Options struct {
	TLS            *tlsmanager.Manager
	Handler        model.QueryHandler
	MaxConnections int
	MaxInFlight    int
	IdleTimeout    time.Duration
	QueryTimeout   time.Duration
}

type Server struct {
	opts    Options
	conns   chan struct{}
	queries chan struct{}

	apply     sync.Mutex
	mu        sync.RWMutex
	listeners map[string]*endpoint
	closed    bool
}

func New(opts Options) *Server {
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 256
	}
	if opts.MaxInFlight <= 0 {
		opts.MaxInFlight = 1024
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Second
	}
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = 10 * time.Second
	}
	return &Server{
		opts: opts, listeners: make(map[string]*endpoint),
		conns: make(chan struct{}, opts.MaxConnections), queries: make(chan struct{}, opts.MaxInFlight),
	}
}

type endpoint struct {
	cfg    model.ListenerConfig
	socket *net.TCPListener
	cancel context.CancelFunc
	ln     *acceptGroup
	http   *http.Server
	done   chan struct{}
}

type listenerSpec struct {
	cfg  model.ListenerConfig
	addr netip.AddrPort
}

func listenerSpecs(listeners []model.ListenerConfig) (map[string]listenerSpec, error) {
	specs := make(map[string]listenerSpec)
	addresses := make(map[netip.AddrPort]bool)
	for _, cfg := range listeners {
		switch cfg.Protocol {
		case model.ProtoDNS:
			continue
		case model.ProtoDoT, model.ProtoDoH:
		default:
			return nil, fmt.Errorf("unsupported protocol for listener %q", cfg.Name)
		}
		addr, err := netip.ParseAddrPort(cfg.Address)
		if err != nil || cfg.Name == "" {
			return nil, errors.New("DoT and DoH listeners require a name and a literal IP:port")
		}
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		if _, exists := specs[cfg.Name]; exists {
			return nil, fmt.Errorf("duplicate listener name %q", cfg.Name)
		}
		if addr.Port() != 0 && addresses[addr] {
			return nil, fmt.Errorf("duplicate encrypted listener address %s", addr)
		}
		addresses[addr] = true
		specs[cfg.Name] = listenerSpec{cfg, addr}
	}
	return specs, nil
}

// Apply swaps listeners after all new addresses have been bound. An unchanged
// listener retains its connections. Replacements at the same address reuse
// the bound TCP socket.
func (s *Server) Apply(listeners []model.ListenerConfig) error {
	specs, err := listenerSpecs(listeners)
	if err != nil {
		return err
	}
	s.apply.Lock()
	defer s.apply.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if len(specs) != 0 {
		if s.opts.TLS == nil || s.opts.TLS.Status().Mode == "" {
			return errors.New("TLS mode is required for DoT and DoH listeners")
		}
		if s.opts.Handler == nil {
			return errors.New("DoT and DoH listeners require a DNS query handler")
		}
	}

	byAddr := make(map[netip.AddrPort]*net.TCPListener)
	for _, old := range s.listeners {
		byAddr[old.socket.Addr().(*net.TCPAddr).AddrPort()] = old.socket
	}

	next := make(map[string]*endpoint, len(specs))
	reused := make(map[*net.TCPListener]bool)
	var opened []*net.TCPListener
	for name, spec := range specs {
		if old := s.listeners[name]; old != nil && old.cfg == spec.cfg {
			next[name] = old
			reused[old.socket] = true
		}
	}
	for name, spec := range specs {
		if next[name] != nil {
			continue
		}
		socket := byAddr[spec.addr]
		if socket == nil || reused[socket] {
			network := "tcp6"
			if spec.addr.Addr().Is4() {
				network = "tcp4"
			}
			socket, err = net.ListenTCP(network, net.TCPAddrFromAddrPort(spec.addr))
			if err != nil {
				for _, openedSocket := range opened {
					_ = openedSocket.Close()
				}
				return fmt.Errorf("bind %s listener %q: %w", spec.cfg.Protocol, name, err)
			}
			opened = append(opened, socket)
		}
		reused[socket] = true
		next[name] = &endpoint{cfg: spec.cfg, socket: socket}
	}

	for name, old := range s.listeners {
		if next[name] != old {
			old.stop()
			if !reused[old.socket] {
				_ = old.socket.Close()
			}
		}
	}
	for name, ep := range next {
		if s.listeners[name] != ep {
			s.start(ep)
		}
	}
	s.mu.Lock()
	s.listeners = next
	s.mu.Unlock()
	return nil
}

// Addr reports the actual address of an active listener, including when port 0 was used.
func (s *Server) Addr(name string) net.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if ep := s.listeners[name]; ep != nil {
		return ep.socket.Addr()
	}
	return nil
}

func (s *Server) Close() error {
	s.apply.Lock()
	defer s.apply.Unlock()
	s.closed = true
	s.mu.Lock()
	listeners := s.listeners
	s.listeners = nil
	s.mu.Unlock()
	for _, ep := range listeners {
		ep.stop()
		_ = ep.socket.Close()
	}
	return nil
}

func (s *Server) start(ep *endpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	ep.cancel = cancel
	ep.done = make(chan struct{})
	_ = ep.socket.SetDeadline(time.Time{})
	ep.ln = &acceptGroup{TCPListener: ep.socket, ctx: ctx, slots: s.conns}
	if ep.cfg.Protocol == model.ProtoDoH {
		var protocols http.Protocols
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		var requests requestGroup
		ep.http = &http.Server{
			Handler: requests.wrap(func(w http.ResponseWriter, r *http.Request) {
				s.serveDoH(ep.cfg.Name, w, r)
			}),
			BaseContext:                  func(net.Listener) context.Context { return ctx },
			TLSConfig:                    s.opts.TLS.TLSConfig("h2", "http/1.1"),
			Protocols:                    &protocols,
			HTTP2:                        &http.HTTP2Config{MaxConcurrentStreams: min(s.opts.MaxInFlight, 16)},
			ReadHeaderTimeout:            s.opts.QueryTimeout,
			ReadTimeout:                  s.opts.QueryTimeout,
			WriteTimeout:                 2 * s.opts.QueryTimeout,
			IdleTimeout:                  s.opts.IdleTimeout,
			MaxHeaderBytes:               96 << 10,
			DisableGeneralOptionsHandler: true,
			ErrorLog:                     log.New(io.Discard, "", 0),
		}
		go func() {
			defer close(ep.done)
			_ = ep.http.ServeTLS(ep.ln, "", "")
			requests.stop()
		}()
		return
	}
	go func() {
		defer close(ep.done)
		s.serveDoT(ctx, ep.cfg.Name, tls.NewListener(ep.ln, s.opts.TLS.TLSConfig("dot")))
	}()
}

func (ep *endpoint) stop() {
	ep.cancel()
	_ = ep.ln.Close()
	if ep.http != nil {
		_ = ep.http.Close()
	}
	<-ep.done
}

// acceptGroup interrupts Accept independently of the underlying TCP socket.
type acceptGroup struct {
	*net.TCPListener
	ctx    context.Context
	slots  chan struct{}
	closed atomic.Bool
}

func (l *acceptGroup) Accept() (net.Conn, error) {
	for !l.closed.Load() {
		raw, err := l.AcceptTCP()
		if l.closed.Load() {
			if raw != nil {
				_ = raw.Close()
			}
			return nil, net.ErrClosed
		}
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			conn := &trackedConn{Conn: raw}
			stop := context.AfterFunc(l.ctx, func() { _ = raw.Close() })
			conn.release = sync.OnceFunc(func() {
				stop()
				<-l.slots
			})
			return conn, nil
		default:
			_ = raw.Close()
		}
	}
	return nil, net.ErrClosed
}

func (l *acceptGroup) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		return l.SetDeadline(time.Now())
	}
	return nil
}

type trackedConn struct {
	net.Conn
	release func()
}

func (c *trackedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

type requestGroup struct {
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

func (g *requestGroup) wrap(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return
		}
		g.active.Add(1)
		g.mu.Unlock()
		defer g.active.Done()
		handler(w, r)
	}
}

func (g *requestGroup) stop() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.active.Wait()
}

func clientIP(remote string) netip.Addr {
	if addr, err := netip.ParseAddrPort(remote); err == nil {
		return addr.Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}
