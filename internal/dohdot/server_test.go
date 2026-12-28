package dohdot

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/tlsmanager"

	"github.com/miekg/dns"
)

type handlerFunc func(context.Context, model.QueryRequest) (*dns.Msg, model.QueryEvent)

func (f handlerFunc) Handle(ctx context.Context, req model.QueryRequest) (*dns.Msg, model.QueryEvent) {
	return f(ctx, req)
}

type inlineVault struct{ private []byte }

func (v inlineVault) Seal([]byte, string) (model.Secret, error) { panic("unexpected Seal") }

func (v inlineVault) Open(s model.Secret, aad string) ([]byte, error) {
	if s != model.SealedPrefix+"fixture" || aad != model.AADTLSKey {
		return nil, fmt.Errorf("unexpected vault input")
	}
	return v.private, nil
}

func newTLS(t *testing.T) (*tlsmanager.Manager, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	m := tlsmanager.New(tlsmanager.Options{Vault: inlineVault{keyPEM}})
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Configure(model.TLSConfig{
		Mode: "pem", CertPEM: string(certPEM), KeyPEM: model.SealedPrefix + "fixture",
	}); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("could not install test root")
	}
	return m, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

func listenerConfig(name string, proto model.ListenerProtocol) model.ListenerConfig {
	return model.ListenerConfig{Name: name, Protocol: proto, Address: "127.0.0.1:0"}
}

func question(name string, padding bool) *dns.Msg {
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	if padding {
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 5)})
	}
	return q
}

func answer(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)},
		&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 15}, A: net.IPv4(192, 0, 2, 2)},
	}
	return m
}

func await(t *testing.T, done <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

func dotConnection(t *testing.T, addr net.Addr, config *tls.Config) *dns.Conn {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr.String(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return &dns.Conn{Conn: conn}
}

func TestDoTReuseAndConcurrentReplies(t *testing.T) {
	m, clientTLS := newTLS(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s := New(Options{TLS: m, MaxInFlight: 2, Handler: handlerFunc(func(ctx context.Context, r model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		if r.Transport != "dot" || r.Listener != "tail" || r.Client != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("unexpected DoT request metadata: %+v", r)
		}
		switch r.Msg.Question[0].Name {
		case "slow.example.":
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
			}
		case "drop.example.":
			return nil, model.QueryEvent{}
		}
		return answer(r.Msg), model.QueryEvent{}
	})})
	t.Cleanup(func() { _ = s.Close() })
	cfg := listenerConfig("tail", model.ProtoDoT)
	if err := s.Apply([]model.ListenerConfig{cfg}); err != nil {
		t.Fatal(err)
	}
	conn := dotConnection(t, s.Addr("tail"), clientTLS)
	slow, fast := question("slow.example.", false), question("fast.example.", true)
	slow.Id, fast.Id = 1, 2
	if err := conn.WriteMsg(slow); err != nil {
		t.Fatal(err)
	}
	await(t, entered, "slow DoT query")
	if err := conn.WriteMsg(fast); err != nil {
		t.Fatal(err)
	}
	frame, err := conn.ReadMsgHeader(nil)
	reply := new(dns.Msg)
	if err != nil || reply.Unpack(frame) != nil || reply.Id != fast.Id || len(frame)%paddingBlock != 0 ||
		reply.IsEdns0() == nil || len(reply.IsEdns0().Option) != 1 || reply.IsEdns0().Option[0].Option() != dns.EDNS0PADDING {
		t.Fatalf("first reply should be the padded fast query, got length=%d id=%d err=%v", len(frame), reply.Id, err)
	}
	close(release)
	reply, err = conn.ReadMsg()
	if err != nil || reply.Id != slow.Id || reply.IsEdns0() != nil {
		t.Fatalf("expected slow unpadded reply: %v", err)
	}

	// Adding or removing an independent listener preserves this TLS stream.
	doh := listenerConfig("web", model.ProtoDoH)
	if err := s.Apply([]model.ListenerConfig{cfg, doh, listenerConfig("dns", model.ProtoDNS)}); err != nil {
		t.Fatal(err)
	}
	if s.Addr("dns") != nil {
		t.Fatal("encrypted server bound a plain DNS listener")
	}
	if err := conn.WriteMsg(question("drop.example.", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ReadMsg(); err == nil {
		t.Fatal("nil response did not close the DoT connection")
	}
}

type observedWriteConn struct {
	net.Conn
	beforeWrite func()
}

func (c observedWriteConn) Write(p []byte) (int, error) {
	c.beforeWrite()
	return c.Conn.Write(p)
}

func TestDoTReleasesSlotBeforeReply(t *testing.T) {
	m, clientTLS := newTLS(t)
	s := New(Options{TLS: m, MaxInFlight: 1, Handler: handlerFunc(func(_ context.Context, q model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		return answer(q.Msg), model.QueryEvent{}
	})})
	server, client := net.Pipe()
	done := make(chan struct{})
	defer func() {
		_ = client.Close()
		await(t, done, "DoT shutdown")
	}()
	// A client can send its next query as soon as it sees the reply, even
	// before Write returns. Observe the slot at that boundary without sleeps.
	observed := observedWriteConn{server, func() {
		if len(s.queries) != 0 {
			t.Error("DoT reply started with the only query slot still occupied")
		}
	}}
	go func() {
		defer close(done)
		s.handleDoT(t.Context(), "dot", tls.Server(observed, m.TLSConfig("dot")))
	}()
	clientTLS.ServerName = "127.0.0.1"
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	conn := &dns.Conn{Conn: tls.Client(client, clientTLS)}
	if err := conn.WriteMsg(question("first.example.", false)); err != nil {
		t.Fatal(err)
	}
	if reply, err := conn.ReadMsg(); err != nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected a successful reply: %v, %v", reply, err)
	}
}

func TestDoTLimitsAndClose(t *testing.T) {
	m, clientTLS := newTLS(t)
	started := make(chan string, 4)
	finished := make(chan struct{}, 4)
	release := make(chan struct{})
	s := New(Options{
		TLS: m, MaxConnections: 1, MaxInFlight: 1, IdleTimeout: time.Second,
		Handler: handlerFunc(func(ctx context.Context, r model.QueryRequest) (*dns.Msg, model.QueryEvent) {
			name := r.Msg.Question[0].Name
			started <- name
			defer func() { finished <- struct{}{} }()
			if name == "first.example." {
				select {
				case <-release:
				case <-ctx.Done():
				}
				return answer(r.Msg), model.QueryEvent{}
			}
			<-ctx.Done()
			return nil, model.QueryEvent{}
		}),
	})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Apply([]model.ListenerConfig{listenerConfig("dot", model.ProtoDoT)}); err != nil {
		t.Fatal(err)
	}
	addr := s.Addr("dot")
	conn := dotConnection(t, addr, clientTLS)
	secondConn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr.String(), clientTLS)
	if err == nil {
		_ = secondConn.Close()
		t.Fatal("accepted a connection above the per-listener limit")
	}
	for _, name := range []string{"first.example.", "second.example."} {
		if err := conn.WriteMsg(question(name, false)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case name := <-started:
		if name != "first.example." {
			t.Fatalf("handler started %q first", name)
		}
	case <-time.After(time.Second):
		t.Fatal("first query never reached handler")
	}
	if refused, err := conn.ReadMsg(); err != nil || refused.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL for excess pipelined query: %v, %v", refused, err)
	}
	close(release)
	if _, err := conn.ReadMsg(); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMsg(question("second.example.", false)); err != nil {
		t.Fatal(err)
	}
	select {
	case name := <-started:
		if name != "second.example." {
			t.Fatalf("expected retried second query, got %q", name)
		}
	case <-time.After(time.Second):
		t.Fatal("second query never reached handler")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, finished, "first query completion")
	await(t, finished, "in-flight query cancellation")
	if _, err := conn.ReadMsg(); err == nil {
		t.Fatal("DoT connection survived server close")
	}
}

func TestDoTIdleTimeout(t *testing.T) {
	m, clientTLS := newTLS(t)
	s := New(Options{TLS: m, IdleTimeout: 50 * time.Millisecond, Handler: handlerFunc(func(context.Context, model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		t.Error("idle connection reached handler")
		return nil, model.QueryEvent{}
	})})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Apply([]model.ListenerConfig{listenerConfig("dot", model.ProtoDoT)}); err != nil {
		t.Fatal(err)
	}
	conn := dotConnection(t, s.Addr("dot"), clientTLS)
	_, err := conn.ReadMsg()
	if err == nil {
		t.Fatal("idle connection was not closed")
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("the client timed out waiting for server to close an idle connection")
	}
}

func newHTTPClient(t *testing.T, config *tls.Config, h2 bool) *http.Client {
	t.Helper()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(h2)
	tr := &http.Transport{TLSClientConfig: config, Protocols: protocols}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 4 * time.Second}
}

func TestDoHHTTP1AndHTTP2(t *testing.T) {
	m, clientTLS := newTLS(t)
	s := New(Options{TLS: m, Handler: handlerFunc(func(_ context.Context, r model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		if r.Transport != "doh" || r.Listener != "web" || r.Client != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("unexpected DoH request metadata: %+v", r)
		}
		if r.Msg.Question[0].Name == "drop.example." {
			return nil, model.QueryEvent{}
		}
		return answer(r.Msg), model.QueryEvent{}
	})})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Apply([]model.ListenerConfig{listenerConfig("web", model.ProtoDoH)}); err != nil {
		t.Fatal(err)
	}
	base := "https://" + s.Addr("web").String()
	q := question("lookup.example.", true)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	drop, _ := question("drop.example.", false).Pack()
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", h2), func(t *testing.T) {
			client := newHTTPClient(t, clientTLS, h2)
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				path := "/dns-query"
				var body io.Reader
				if method == http.MethodGet {
					path += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
				} else {
					body = bytes.NewReader(wire)
				}
				req, _ := http.NewRequestWithContext(t.Context(), method, base+path, body)
				req.Header.Set("Content-Type", dnsMediaType)
				req.Header.Set("X-Forwarded-For", "203.0.113.44")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				got := new(dns.Msg)
				proto := 1
				if h2 {
					proto = 2
				}
				if err != nil || resp.ProtoMajor != proto || resp.StatusCode != http.StatusOK ||
					resp.Header.Get("Content-Type") != dnsMediaType || resp.Header.Get("Cache-Control") != "private, max-age=15" ||
					len(data)%paddingBlock != 0 || got.Unpack(data) != nil || got.Id != q.Id || len(got.Answer) != 2 {
					t.Fatalf("unexpected %s response with %s: %s, headers %v, DNS length %d, error %v", method, resp.Proto, resp.Status, resp.Header, len(data), err)
				}
			}
			for _, tc := range []struct {
				method, path, mediaType string
				body                    io.Reader
				want                    int
			}{
				{http.MethodGet, "/other", "", nil, 404},
				{http.MethodGet, "/dns-query", "", nil, 400},
				{http.MethodGet, "/dns-query?dns=bad%25", "", nil, 400},
				{http.MethodGet, "/dns-query?dns=a&dns=b", "", nil, 400},
				{http.MethodGet, "/dns-query?dns=" + strings.Repeat("A", base64.RawURLEncoding.EncodedLen(dns.MaxMsgSize)+1), "", nil, 413},
				{http.MethodPut, "/dns-query", "", nil, 405},
				{http.MethodPost, "/dns-query", "application/json", strings.NewReader("{}"), 415},
				{http.MethodPost, "/dns-query", dnsMediaType, strings.NewReader("not DNS"), 400},
				{http.MethodPost, "/dns-query", dnsMediaType, bytes.NewReader(append(slices.Clone(wire), 0)), 400},
				{http.MethodPost, "/dns-query", dnsMediaType, bytes.NewReader(make([]byte, dns.MaxMsgSize+1)), 413},
				{http.MethodPost, "/dns-query", dnsMediaType, io.LimitReader(bytes.NewReader(make([]byte, dns.MaxMsgSize+1)), dns.MaxMsgSize+1), 413},
				{http.MethodPost, "/dns-query", dnsMediaType, bytes.NewReader(drop), 403},
			} {
				req, err := http.NewRequestWithContext(t.Context(), tc.method, base+tc.path, tc.body)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", tc.mediaType)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != tc.want {
					t.Errorf("%s %s: got HTTP %d, want %d", tc.method, strings.Split(tc.path, "?")[0], resp.StatusCode, tc.want)
				}
			}
		})
	}
}

func TestApplyRequiresTLSAndReusesAddress(t *testing.T) {
	c := listenerConfig("dot", model.ProtoDoT)
	m := tlsmanager.New(tlsmanager.Options{})
	defer m.Close()
	if err := New(Options{TLS: m}).Apply([]model.ListenerConfig{c}); err == nil || !strings.Contains(err.Error(), "TLS mode") {
		t.Fatalf("missing mode returned %v", err)
	}
	m, clientTLS := newTLS(t)
	s := New(Options{TLS: m, Handler: handlerFunc(func(_ context.Context, r model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		return answer(r.Msg), model.QueryEvent{}
	})})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Apply([]model.ListenerConfig{c}); err != nil {
		t.Fatal(err)
	}
	addr := s.Addr("dot")
	conn := dotConnection(t, addr, clientTLS)
	if err := s.Apply([]model.ListenerConfig{c, {Name: "clash", Protocol: model.ProtoDoH, Address: addr.String()}}); err == nil {
		t.Fatal("Apply bound an already active address")
	}
	if err := conn.WriteMsg(question("unchanged.example.", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ReadMsg(); err != nil {
		t.Fatal("failed Apply disturbed unchanged DoT listener:", err)
	}
	if err := s.Apply([]model.ListenerConfig{{Name: "replacement", Protocol: model.ProtoDoH, Address: addr.String()}}); err != nil {
		t.Fatal(err)
	}
	if s.Addr("dot") != nil || s.Addr("replacement").String() != addr.String() {
		t.Fatal("address was not handed to the new listener")
	}
	if _, err := conn.ReadMsg(); err == nil {
		t.Fatal("replaced DoT listener kept its connection open")
	}
	client := newHTTPClient(t, clientTLS, true)
	wire, _ := question("replacement.example.", false).Pack()
	resp, err := client.Get("https://" + addr.String() + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(wire))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("replacement returned %s", resp.Status)
	}
}

func TestDoHCloseCancelsHandler(t *testing.T) {
	m, clientTLS := newTLS(t)
	entered, canceled := make(chan struct{}), make(chan struct{})
	s := New(Options{TLS: m, Handler: handlerFunc(func(ctx context.Context, _ model.QueryRequest) (*dns.Msg, model.QueryEvent) {
		close(entered)
		<-ctx.Done()
		close(canceled)
		return nil, model.QueryEvent{}
	})})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Apply([]model.ListenerConfig{listenerConfig("web", model.ProtoDoH)}); err != nil {
		t.Fatal(err)
	}
	wire, _ := question("close.example.", false).Pack()
	path := "https://" + s.Addr("web").String() + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(wire)
	client := newHTTPClient(t, clientTLS, true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := client.Get(path)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	await(t, entered, "DoH handler entry")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, canceled, "DoH handler cancellation")
	await(t, done, "DoH client exit")
}

func TestEncryptedListenersShareAdmissionLimits(t *testing.T) {
	for _, tc := range []struct {
		name        string
		conns, want int
	}{
		{"query budget", 2, http.StatusServiceUnavailable},
		{"connection budget", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, clientTLS := newTLS(t)
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			s := New(Options{TLS: m, MaxConnections: tc.conns, MaxInFlight: 1, Handler: handlerFunc(func(ctx context.Context, q model.QueryRequest) (*dns.Msg, model.QueryEvent) {
				entered <- struct{}{}
				if q.Transport == "dot" {
					select {
					case <-release:
					case <-ctx.Done():
					}
				}
				return answer(q.Msg), model.QueryEvent{}
			})})
			defer s.Close()
			if err := s.Apply([]model.ListenerConfig{listenerConfig("dot", model.ProtoDoT), listenerConfig("web", model.ProtoDoH)}); err != nil {
				t.Fatal(err)
			}
			conn := dotConnection(t, s.Addr("dot"), clientTLS)
			q := question("request.test.", false)
			if err := conn.WriteMsg(q); err != nil {
				t.Fatal(err)
			}
			await(t, entered, "DoT admitted")
			wire, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			hc := newHTTPClient(t, clientTLS, true)
			resp, err := hc.Post("https://"+s.Addr("web").String()+"/dns-query", dnsMediaType, bytes.NewReader(wire))
			code := 0
			if err == nil {
				code = resp.StatusCode
				resp.Body.Close()
			}
			if code != tc.want {
				t.Errorf("DoH admission got %d (%v), want %d", code, err, tc.want)
			}
			close(release)
			if _, err := conn.ReadMsg(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
