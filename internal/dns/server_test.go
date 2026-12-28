package dnsserver

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

type handlerFunc func(context.Context, model.QueryRequest) (*dns.Msg, model.QueryEvent)

func (f handlerFunc) Handle(ctx context.Context, req model.QueryRequest) (*dns.Msg, model.QueryEvent) {
	return f(ctx, req)
}

func echoHandler(_ context.Context, req model.QueryRequest) (*dns.Msg, model.QueryEvent) {
	out := new(dns.Msg).SetReply(req.Msg)
	out.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: req.Msg.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{req.Listener, req.Transport, req.Client.String()},
	}}
	return out, model.QueryEvent{}
}

func listenerConfig(name string) model.ListenerConfig {
	return model.ListenerConfig{Name: name, Protocol: model.ProtoDNS, Address: "127.0.0.1:0"}
}

func TestPlainDNSApplyKeepsConnections(t *testing.T) {
	s := NewServer(handlerFunc(echoHandler), ServerOptions{})
	t.Cleanup(func() { s.Close() })
	initial := listenerConfig("one")
	if err := s.Apply([]model.ListenerConfig{initial, {Name: "other", Protocol: model.ProtoDoT, Address: "invalid"}}); err != nil {
		t.Fatal(err)
	}
	tcp := s.Addr("one", "tcp").String()
	udp := s.Addr("one", "udp").String()
	if tcp != udp || s.Addr("other", "tcp") != nil {
		t.Fatalf("TCP %s UDP %s", tcp, udp)
	}
	q := new(dns.Msg).SetQuestion("public.example.", dns.TypeTXT)
	c := &dns.Client{Net: "udp", Timeout: time.Second}
	got, _, err := c.Exchange(q, udp)
	if err != nil || strings.Join(got.Answer[0].(*dns.TXT).Txt, ",") != "one,udp,127.0.0.1" {
		t.Fatalf("UDP query: %v, %v", got, err)
	}
	c.Net = "tcp"
	conn, err := c.Dial(tcp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	checkTCP := func() {
		t.Helper()
		got, _, err := c.ExchangeWithConn(q, conn)
		if err != nil || strings.Join(got.Answer[0].(*dns.TXT).Txt, ",") != "one,tcp,127.0.0.1" {
			t.Fatalf("TCP query: %v, %v", got, err)
		}
	}
	checkTCP()
	other := listenerConfig("two")
	if err := s.Apply([]model.ListenerConfig{other, initial}); err != nil {
		t.Fatal(err)
	}
	checkTCP()
	if s.Addr("two", "tcp") == nil || s.Addr("one", "tcp").String() != tcp {
		t.Fatal("apply failed to preserve or open the expected listeners")
	}

	conflict, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conflict.Close() })
	bad := model.ListenerConfig{Name: "bad", Address: conflict.LocalAddr().String(), Protocol: model.ProtoDNS}
	if err := s.Apply([]model.ListenerConfig{initial, listenerConfig("temp"), bad}); err == nil {
		t.Fatal("binding a conflicting port succeeded")
	}
	if s.Addr("temp", "tcp") != nil || s.Addr("two", "tcp") == nil {
		t.Fatal("failed Apply changed the live configuration")
	}
	checkTCP()
	if err := s.Apply([]model.ListenerConfig{initial}); err != nil {
		t.Fatal(err)
	}
	if s.Addr("two", "tcp") != nil {
		t.Fatal("removed listener is still registered")
	}
	checkTCP()
}

func TestPackReplyLimits(t *testing.T) {
	req := new(dns.Msg).SetQuestion("large.example.", dns.TypeTXT)
	resp := new(dns.Msg).SetReply(req).SetEdns0(1232, false)
	for range 12 {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: "large.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat("a", 230)},
		})
	}
	for _, tc := range []struct {
		advertised uint16
		max        int
	}{{0, 512}, {400, 512}, {900, 900}, {4096, 1232}} {
		in := req.Copy()
		if tc.advertised != 0 {
			in.SetEdns0(tc.advertised, false)
		}
		wire, err := PackReply(in, resp, "udp")
		if err != nil || len(wire) > tc.max || len(wire) < tc.max-250 {
			t.Fatalf("advertised %d: got %d bytes, error %v", tc.advertised, len(wire), err)
		}
		var unpacked dns.Msg
		if err := unpacked.Unpack(wire); err != nil || !unpacked.Truncated || len(unpacked.Question) != 1 {
			t.Fatalf("truncated UDP response: %v %v", unpacked, err)
		}
	}
	wire, err := PackReply(req, resp, "tcp")
	var full dns.Msg
	if err != nil || full.Unpack(wire) != nil || full.Truncated || len(full.Answer) != 12 || resp.Truncated {
		t.Fatalf("TCP reply: %d records, %v", len(full.Answer), err)
	}
}

func TestPlainDNSConnectionLimitsAndReadTimeout(t *testing.T) {
	s := NewServer(handlerFunc(echoHandler), ServerOptions{
		MaxTCPConnections: 1, IdleTimeout: time.Second, ReadTimeout: 80 * time.Millisecond,
	})
	t.Cleanup(func() { s.Close() })
	preopened, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { preopened.Close() })
	if err := s.Serve("preopened", nil, preopened); err != nil {
		t.Fatal(err)
	}
	client := &dns.Client{Net: "tcp", Timeout: 500 * time.Millisecond}
	first, err := client.Dial(preopened.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	q := new(dns.Msg).SetQuestion("public.example.", dns.TypeTXT)
	if _, _, err := client.ExchangeWithConn(q, first); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Exchange(q, preopened.Addr().String()); err == nil {
		t.Fatal("second TCP connection was served at capacity")
	} else if timeout(err) {
		t.Fatalf("second connection was not promptly closed: %v", err)
	}
	if _, err := first.Conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	first.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := first.Conn.Read(make([]byte, 1)); err == nil || timeout(err) {
		t.Fatalf("incomplete frame was not closed by the server read deadline: %v", err)
	}
}

func TestPlainDNSQueryLimitAndGracefulClose(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	s := NewServer(handlerFunc(func(ctx context.Context, req model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		if req.Msg.Question[0].Name == "held.example." {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, model.QueryEvent{}
			}
		}
		return echoHandler(ctx, req)
	}), ServerOptions{MaxConcurrentQueries: 1})
	t.Cleanup(func() { s.Close() })
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	if err := s.Serve("preopened", udp, nil); err != nil {
		t.Fatal(err)
	}
	addr := udp.LocalAddr().String()
	client := &dns.Client{Net: "udp", Timeout: time.Second}
	held := make(chan error, 1)
	go func() {
		_, _, err := client.Exchange(new(dns.Msg).SetQuestion("held.example.", dns.TypeTXT), addr)
		held <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first UDP query did not start")
	}
	other := &dns.Client{Net: "udp", Timeout: 50 * time.Millisecond}
	if _, _, err := other.Exchange(new(dns.Msg).SetQuestion("other.example.", dns.TypeTXT), addr); !timeout(err) {
		t.Fatalf("over-budget query was not dropped: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	deadline := time.Now().Add(time.Second)
	for s.Addr("preopened", "udp") != nil {
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("close did not stop accepting new queries")
		}
		runtime.Gosched()
	}
	select {
	case err := <-closed:
		close(release)
		t.Fatalf("server closed while a reply was in progress: %v", err)
	default:
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatalf("accepted UDP query lost during shutdown: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed server accepted configuration: %v", err)
	}
}

func timeout(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}
