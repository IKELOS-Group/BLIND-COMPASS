package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
)

const relayIdleTimeout = 90 * time.Second

type relayClientKey struct {
	name, host, path, pins string
	address                netip.AddrPort
}

func (h httpsHop) relayKey(name string) relayClientKey {
	var pins []byte
	for _, hash := range h.hashes {
		pins = appendField(pins, hash)
	}
	return relayClientKey{name, h.host, h.path, string(pins), netip.AddrPortFrom(h.addrs[0], h.port)}
}

// relayClient owns one connection and TLS session cache for a relay on one
// tunnel. ClientConn allows warming TLS without sending an HTTP request, and
// leaves both connection lifetime and retries under the engine's control.
type relayClient struct {
	hop       httpsHop
	transport *http.Transport
	ctx       context.Context
	cancel    context.CancelFunc
	probes    int // protected by Engine.mu

	mu       sync.Mutex
	conn     *http.ClientConn
	users    int
	inFlight sync.WaitGroup
	idle     *time.Timer
}

// holdRelayClient keeps the client alive until the probe receives a verdict.
func (e *Engine) holdRelayClient(t *tunnel, d model.TunnelDialer, r *route) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t.ctx.Err() != nil {
		return t.ctx.Err()
	}
	if t.info.Direct || d.Info().Direct {
		return errDirectODoH
	}
	client := e.relayClientLocked(t, d, r.relay.name, r.hop)
	client.probes++
	r.relayClient = client
	return nil
}

func (e *Engine) relayClientLocked(t *tunnel, d model.TunnelDialer, name string, hop httpsHop) *relayClient {
	key := hop.relayKey(name)
	client := t.relayClients[key]
	if client == nil {
		tr := hop.transport(d, e.opts.RootCAs)
		tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		ctx, cancel := context.WithCancel(t.ctx)
		client = &relayClient{hop: hop, transport: tr, ctx: ctx, cancel: cancel}
		t.relayClients[key] = client
	}
	return client
}

// releaseRelayProbeLocked runs after the caller has handled the probe verdict.
func (e *Engine) releaseRelayProbeLocked(t *tunnel, r *route) {
	if r.relayClient != nil {
		r.relayClient.probes--
		e.pruneRelayClientsLocked(t)
	}
}

func (e *Engine) pruneRelayClientsLocked(t *tunnel) {
	for key, client := range t.relayClients {
		if client.probes == 0 && !slices.ContainsFunc(t.routes, func(r *route) bool { return r.relayClient == client }) {
			delete(t.relayClients, key)
			e.retireRelayClientLocked(t, client)
		}
	}
}

func (e *Engine) stopTunnelLocked(t *tunnel) {
	t.cancel()
	for key, client := range t.relayClients {
		delete(t.relayClients, key)
		e.retireRelayClientLocked(t, client)
	}
}

func (e *Engine) retireRelayClientLocked(t *tunnel, client *relayClient) {
	client.cancel()
	t.relayClosing.Add(1)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer t.relayClosing.Done()
		client.close()
	}()
}

func (c *relayClient) acquire(ctx context.Context) (*http.ClientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.conn == nil || c.conn.Err() != nil {
		c.closeConnLocked()
		dial, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(c.ctx, cancel)()
		conn, err := c.transport.NewClientConn(dial, "https", c.hop.authority())
		if err != nil {
			return nil, httpsIOError{err}
		}
		c.conn = conn
	}
	if err := c.ctx.Err(); err != nil {
		c.closeConnLocked()
		return nil, err
	}
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	c.users++
	c.inFlight.Add(1)
	return c.conn, nil
}

func (c *relayClient) release() {
	defer c.inFlight.Done()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users--
	if c.users != 0 || c.conn == nil || c.ctx.Err() != nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(relayIdleTimeout, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.idle == timer {
			c.closeConnLocked()
		}
	})
	c.idle = timer
}

func (c *relayClient) closeConnLocked() {
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func (c *relayClient) close() {
	c.mu.Lock()
	c.closeConnLocked()
	c.mu.Unlock()
	c.inFlight.Wait()
}

func (c *relayClient) warm(ctx context.Context) error {
	if _, err := c.acquire(ctx); err != nil {
		return err
	}
	c.release()
	return nil
}

func (c *relayClient) post(ctx context.Context, query string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()
	for attempt := 0; ; attempt++ {
		conn, err := c.acquire(ctx)
		if err != nil {
			return nil, err
		}
		var wroteHeaders atomic.Bool
		trace := &httptrace.ClientTrace{WroteHeaders: func() { wroteHeaders.Store(true) }}
		out, err := c.hop.request(httptrace.WithClientTrace(ctx, trace), conn, http.MethodPost, query, odohContentType, body)
		c.release()
		if attempt != 0 || ctx.Err() != nil || !lostRelayConnection(conn, err, wroteHeaders.Load()) {
			return out, err
		}
		// An oblivious DNS lookup is idempotent. Resend it once on a fresh
		// connection unless another query already replaced this connection.
		c.mu.Lock()
		if c.conn == conn {
			c.closeConnLocked()
		}
		c.mu.Unlock()
	}
}

func lostRelayConnection(conn *http.ClientConn, err error, wroteHeaders bool) bool {
	var wire httpsIOError
	if !errors.As(err, &wire) {
		return false
	}
	if !wroteHeaders && (conn.Err() != nil || conn.Available() == 0 && conn.InFlight() == 0) {
		return true
	}
	if conn.Err() == nil {
		return false
	}
	var operation *net.OpError
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || (errors.As(err, &operation) && !operation.Timeout())
}
