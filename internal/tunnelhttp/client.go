// Package tunnelhttp builds HTTP clients whose connections and DNS lookups
// stay inside the VPN tunnel. It never touches the host dialer or resolver.
package tunnelhttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

// Resolver is the part of model.UpstreamResolver needed to look up hosts.
type Resolver interface {
	Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error)
}

// New returns a client that dials through egress and resolves through r.
// Connections are not reused, so no idle socket pins a draining tunnel.
func New(egress model.Egress, r Resolver, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             nil, // ignore HTTP_PROXY: it would leave the tunnel
			DisableKeepAlives: true,
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return Dial(ctx, egress, r, network, address)
			},
		},
	}
}

// Dial resolves address through r and connects through a leased tunnel. The
// lease is released when the connection closes.
func Dial(ctx context.Context, egress model.Egress, r Resolver, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := lookup(ctx, r, host)
	if err != nil {
		return nil, err
	}
	lease, err := egress.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		c, err := lease.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return &leasedConn{Conn: c, release: sync.OnceFunc(lease.Release)}, nil
		}
		errs = append(errs, err)
	}
	lease.Release()
	return nil, errors.Join(errs...)
}

type leasedConn struct {
	net.Conn
	release func()
}

func (c *leasedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func lookup(ctx context.Context, r Resolver, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(host), dns.TypeA)
	resp, _, err := r.Resolve(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("resolve %s through tunnel: %w", host, err)
	}
	var out []netip.Addr
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("resolve %s through tunnel: no address (%s)", host, dns.RcodeToString[resp.Rcode])
	}
	return out, nil
}
