// Package reverse adds client hostnames to query events using local zones and
// operator-configured private PTR resolvers.
package reverse

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const lookupTimeout = 1500 * time.Millisecond

func normalize(addr netip.Addr) netip.Addr { return addr.WithZone("").Unmap() }

// LookupPTR sends a reverse query for clientAddr to an allowed IP endpoint.
func LookupPTR(ctx context.Context, endpoint netip.AddrPort, clientAddr netip.Addr) (hostname string, ttl time.Duration, negative bool, err error) {
	endpoint = netip.AddrPortFrom(normalize(endpoint.Addr()), endpoint.Port())
	clientAddr = normalize(clientAddr)
	if endpoint.Port() == 0 || !model.IsReverseAddressAllowed(endpoint.Addr()) || !model.IsReverseAddressAllowed(clientAddr) {
		return "", 0, false, errors.New("PTR lookup requires an allowed endpoint and client address")
	}

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	name, _ := dns.ReverseAddr(clientAddr.String())
	query := new(dns.Msg).SetQuestion(name, dns.TypePTR)
	resp, err := exchange(ctx, "udp", endpoint, query)
	if err == nil && resp.Truncated {
		resp, err = exchange(ctx, "tcp", endpoint, query)
	}
	if err != nil {
		return "", 0, false, err
	}
	if resp.Truncated {
		return "", 0, false, errors.New("truncated TCP PTR response")
	}
	switch resp.Rcode {
	case dns.RcodeNameError:
		return "", 0, true, nil
	case dns.RcodeSuccess:
		hostname, ttl = ptrAnswer(name, resp.Answer)
		return hostname, ttl, hostname == "", nil
	default:
		return "", 0, false, fmt.Errorf("PTR response code %d", resp.Rcode)
	}
}

func exchange(ctx context.Context, network string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, endpoint.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(query); err != nil {
		return nil, err
	}
	resp, err := dc.ReadMsg()
	if err != nil {
		return nil, err
	}
	// A truncated UDP reply may carry only a header.
	headerOnly := network == "udp" && resp.Truncated && len(resp.Question) == 0
	if resp.Id != query.Id || !resp.Response || resp.Opcode != query.Opcode ||
		(!headerOnly && !cache.Matches(resp, query)) {
		return nil, errors.New("invalid PTR response")
	}
	return resp, nil
}

func ptrAnswer(name string, answer []dns.RR) (string, time.Duration) {
	const maxAliases = 8
	var seen [maxAliases + 1]string
	name = dns.CanonicalName(name)
	ttl := ^uint32(0)
	for hops := 0; hops <= maxAliases; hops++ {
		if slices.Contains(seen[:hops], name) {
			break
		}
		seen[hops] = name
		var alias *dns.CNAME
		for _, rr := range answer {
			h := rr.Header()
			if h.Class != dns.ClassINET || dns.CanonicalName(h.Name) != name {
				continue
			}
			switch record := rr.(type) {
			case *dns.PTR:
				if hostname, ok := model.ValidClientHostname(record.Ptr); ok {
					return hostname, time.Duration(min(ttl, h.Ttl)) * time.Second
				}
			case *dns.CNAME:
				alias = record
			}
		}
		if alias == nil {
			break
		}
		name = dns.CanonicalName(alias.Target)
		ttl = min(ttl, alias.Hdr.Ttl)
	}
	return "", 0
}
