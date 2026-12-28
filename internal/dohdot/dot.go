package dohdot

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func (s *Server) serveDoT(ctx context.Context, name string, listener net.Listener) {
	defer listener.Close()
	var connections sync.WaitGroup
	defer connections.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		connections.Go(func() { s.handleDoT(ctx, name, conn.(*tls.Conn)) })
	}
}

func (s *Server) handleDoT(parent context.Context, name string, conn *tls.Conn) {
	ctx, cancel := context.WithCancel(parent)
	var requests sync.WaitGroup
	defer func() {
		cancel()
		_ = conn.NetConn().Close()
		requests.Wait()
	}()

	handshake, done := context.WithTimeout(ctx, s.opts.QueryTimeout)
	err := conn.HandshakeContext(handshake)
	done()
	if err != nil {
		return
	}

	client := clientIP(conn.RemoteAddr().String())
	var writes sync.Mutex
	writeReplyLocked := func(reply *dns.Msg, pad paddingRequest) error {
		b, err := packResponse(reply, pad)
		if err != nil {
			return err
		}
		wire := make([]byte, 2, len(b)+2)
		binary.BigEndian.PutUint16(wire, uint16(len(b)))
		wire = append(wire, b...)
		_ = conn.SetWriteDeadline(time.Now().Add(s.opts.QueryTimeout))
		_, err = conn.Write(wire)
		return err
	}
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(s.opts.IdleTimeout))
		var header [2]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		frame := make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(conn, frame); err != nil {
			return
		}
		msg, err := unpackQuery(frame)
		if err != nil {
			return
		}
		select {
		case s.queries <- struct{}{}:
		default:
			writes.Lock()
			err := writeReplyLocked(new(dns.Msg).SetRcode(msg, dns.RcodeServerFailure), responsePadding(msg))
			writes.Unlock()
			if err != nil {
				return
			}
			continue
		}
		requests.Go(func() {
			pad := responsePadding(msg)
			queryCtx, cancelQuery := context.WithTimeout(ctx, s.opts.QueryTimeout)
			reply, _ := s.opts.Handler.Handle(queryCtx, model.QueryRequest{
				Msg: msg, Listener: name, Client: client, Transport: string(model.ProtoDoT),
			})
			cancelQuery()
			// Keep waiting writers bounded, but free the query slot before
			// the client can see this reply and immediately send another query.
			writes.Lock()
			defer writes.Unlock()
			<-s.queries
			if reply == nil || writeReplyLocked(reply, pad) != nil {
				cancel()
				_ = conn.NetConn().Close()
			}
		})
	}
}
