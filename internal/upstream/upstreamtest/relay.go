package upstreamtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

var anonMagic = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0}

// Relay is a mock Anonymized DNSCrypt relay.
type Relay struct {
	server
	faults
	dial DialFunc

	UDP, TCP atomic.Int64 // queries relayed per transport
	Rejected atomic.Int64 // packets without a valid relay header
	Oversize atomic.Int64 // replies dropped for being larger than the query
}

// NewRelay returns a relay that forwards with dial.
func NewRelay(dial DialFunc) *Relay {
	r := &Relay{dial: dial}
	r.init()
	return r
}

// Serve relays datagrams from pc and streams from l; either may be nil.
func (r *Relay) Serve(pc net.PacketConn, l net.Listener) { r.serve(pc, l, r.handle) }

func (r *Relay) handle(network string, msg []byte) []byte {
	if len(msg) < 28 || !bytes.HasPrefix(msg, anonMagic) {
		r.Rejected.Add(1)
		return nil
	}
	ip := netip.AddrFrom16([16]byte(msg[10:26])).Unmap()
	dst := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(msg[26:28])).String()
	if network == "udp" {
		r.UDP.Add(1)
	} else {
		r.TCP.Add(1)
	}
	f, drop := r.next()
	if drop || !r.sleep(f.Delay) {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
	defer cancel()
	c, err := r.dial(ctx, network, dst)
	if err != nil {
		return nil
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	var reply []byte
	if network == "tcp" {
		if writeFrame(c, msg[28:]) != nil {
			return nil
		}
		if reply, err = readFrame(c); err != nil {
			return nil
		}
	} else {
		if _, err := c.Write(msg[28:]); err != nil {
			return nil
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		reply = buf[:n]
	}
	// As real relays do: never return more than was sent.
	if len(reply) > len(msg)-28 {
		r.Oversize.Add(1)
		return nil
	}
	if f.Mangle != nil {
		reply = f.Mangle(reply)
	}
	return reply
}
