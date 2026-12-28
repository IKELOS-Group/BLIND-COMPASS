package dohdot

import (
	"encoding/binary"
	"errors"
	"slices"

	"github.com/miekg/dns"
)

const paddingBlock = 468

func unpackQuery(wire []byte) (*dns.Msg, error) {
	q := new(dns.Msg)
	if len(wire) < 12 || len(wire) > dns.MaxMsgSize || q.Unpack(wire) != nil || q.Response ||
		len(q.Question) == 0 || !exactWireLength(wire) {
		return nil, errors.New("invalid DNS query")
	}
	return q, nil
}

// Msg.Unpack permits trailing bytes and some mismatched section counts.
func exactWireLength(wire []byte) bool {
	questions := int(binary.BigEndian.Uint16(wire[4:]))
	records := int(binary.BigEndian.Uint16(wire[6:])) + int(binary.BigEndian.Uint16(wire[8:])) +
		int(binary.BigEndian.Uint16(wire[10:]))
	off := 12
	for i := 0; i < questions+records; i++ {
		_, next, err := dns.UnpackDomainName(wire, off)
		if err != nil {
			return false
		}
		if i < questions {
			off = next + 4
		} else {
			if len(wire)-next < 10 {
				return false
			}
			off = next + 10 + int(binary.BigEndian.Uint16(wire[next+8:]))
		}
		if off > len(wire) {
			return false
		}
	}
	return off == len(wire)
}

type paddingRequest struct {
	size uint16
	do   bool
}

func responsePadding(q *dns.Msg) paddingRequest {
	if opt := q.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if option.Option() == dns.EDNS0PADDING {
				return paddingRequest{size: max(opt.UDPSize(), dns.MinMsgSize), do: opt.Do()}
			}
		}
	}
	return paddingRequest{}
}

func packResponse(reply *dns.Msg, pad paddingRequest) ([]byte, error) {
	reply = reply.Copy()
	reply.Compress = true
	if pad.size == 0 {
		return packDNS(reply)
	}
	opt := reply.IsEdns0()
	if opt == nil {
		reply.SetEdns0(pad.size, pad.do)
		opt = reply.IsEdns0()
	}
	opt.Option = slices.DeleteFunc(opt.Option, func(o dns.EDNS0) bool {
		return o.Option() == dns.EDNS0PADDING
	})
	padding := new(dns.EDNS0_PADDING)
	opt.Option = append(opt.Option, padding)
	wire, err := packDNS(reply)
	if err != nil {
		return nil, err
	}
	n := (paddingBlock - len(wire)%paddingBlock) % paddingBlock
	if n == 0 || len(wire)+n > dns.MaxMsgSize {
		return wire, nil
	}
	padding.Padding = make([]byte, n)
	return packDNS(reply)
}

func packDNS(reply *dns.Msg) ([]byte, error) {
	wire, err := reply.Pack()
	if len(wire) > dns.MaxMsgSize {
		return nil, errors.New("DNS response exceeds wire size limit")
	}
	return wire, err
}
