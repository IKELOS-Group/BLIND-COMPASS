package filter

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func loopbackServer(t *testing.T, handler http.HandlerFunc, tls bool) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	if tls {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	return server
}

func TestHTTPSRefreshAndCache(t *testing.T) {
	const remote = `||remote.example^
192.0.2.5 remote-hosts.example
||ip.example^$dnsrewrite=192.0.2.5
||cname.example^$dnsrewrite=elsewhere.example
||txt.example^$dnsrewrite=NOERROR;TXT;outside
||nx.example^$dnsrewrite=NXDOMAIN
||refused.example^$dnsrewrite=REFUSED;;
||empty.example^$dnsrewrite=NOERROR
||^$dnsrewrite=NXDOMAIN
`
	var response atomic.Int32
	var downgrade atomic.Int32
	plain := loopbackServer(t, func(w http.ResponseWriter, _ *http.Request) {
		downgrade.Add(1)
	}, false)
	tls := loopbackServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/changed" {
			_, _ = io.WriteString(w, "||changed.example^\n")
			return
		}
		switch response.Load() {
		case 1:
			http.Error(w, "failed", http.StatusServiceUnavailable)
		case 2:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "\n <!doctype html><html>\n||rejected.example^\n")
		case 3:
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case 4:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "||rejected.example^\n")
		case 5:
			_, _ = io.WriteString(w, "||^\n*\n||invalid.example^$script\n")
		case 6:
			w.Header().Set("Content-Length", "67108865")
		case 7:
			http.Redirect(w, r, "/changed", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, remote)
			_ = gz.Close()
		}
	}, true)
	cache := t.TempDir()
	e := New(Options{Client: tls.Client(), CacheDir: cache})
	t.Cleanup(func() { _ = e.Close() })
	lists := []model.BlocklistConfig{{Name: "remote", URL: tls.URL}}
	configure(t, e, lists, nil, model.BlockingConfig{})
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"remote", "remote-hosts", "ip", "cname", "txt"} {
		v := e.Match(request(name + ".example"))
		if v.Action != model.FilterBlock || v.List != "remote" || v.RewriteCNAME != "" || len(v.Answer) != 1 ||
			v.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
			t.Fatalf("unsafe or missing remote verdict for %s: %+v", name, v)
		}
	}
	for i, name := range []string{"empty", "nx", "refused"} {
		v := e.Match(request(name + ".example"))
		if v.Action != model.FilterRewrite || v.Rcode != []int{0, dns.RcodeNameError, dns.RcodeRefused}[i] ||
			len(v.Answer) != 0 {
			t.Fatalf("remote rcode verdict for %s: %+v", name, v)
		}
	}
	good := e.Lists()[0]
	if good.Rules != 8 || good.Skipped != 1 || good.UpdatedAt.IsZero() {
		t.Fatalf("status = %+v", good)
	}
	for i := int32(1); i <= 6; i++ {
		response.Store(i)
		if err := e.Refresh(context.Background()); err == nil {
			t.Fatalf("accepted bad response %d", i)
		}
		status := e.Lists()[0]
		if status.LastError == "" || !status.UpdatedAt.Equal(good.UpdatedAt) ||
			e.Match(request("remote.example")).Action != model.FilterBlock ||
			e.Match(request("rejected.example")).Action != model.FilterNone {
			t.Fatalf("lost last good on failure %d: %+v", i, status)
		}
	}
	if downgrade.Load() != 0 {
		t.Fatal("HTTPS redirect reached the HTTP server")
	}
	offline := New(Options{CacheDir: cache, Client: &http.Client{}})
	t.Cleanup(func() { _ = offline.Close() })
	configure(t, offline, lists, nil, model.BlockingConfig{})
	if err := offline.Refresh(context.Background()); err == nil ||
		offline.Match(request("remote.example")).Action != model.FilterBlock {
		t.Fatal("missing explicit client should preserve usable boot cache")
	}
	response.Store(7)
	if err := e.Refresh(context.Background()); err != nil || e.Match(request("changed.example")).Action != model.FilterBlock {
		t.Fatalf("same-scheme redirect failed: %v", err)
	}
	lists[0].URL += "/changed"
	configure(t, e, lists, nil, model.BlockingConfig{})
	if e.Match(request("changed.example")).Action != model.FilterNone {
		t.Fatal("changed URL reused old list body")
	}
	if err := e.Refresh(context.Background()); err != nil || e.Match(request("changed.example")).Action != model.FilterBlock {
		t.Fatalf("new URL refresh failed: %v", err)
	}
}

func TestGzipExpandedSizeLimit(t *testing.T) {
	var compressed strings.Builder
	gz := gzip.NewWriter(&compressed)
	chunk := strings.Repeat("#", 1<<20)
	for range 65 {
		if _, err := gz.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readBody(strings.NewReader(compressed.String()), "gzip", -1); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Fatalf("expanded oversize body error = %v", err)
	}
}

func TestMatchDuringRefresh(t *testing.T) {
	var count atomic.Int32
	tls := loopbackServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "||stable.example^\n")
		if count.Add(1)%2 == 0 {
			_, _ = io.WriteString(w, "||other.example^\n")
		}
	}, true)
	e := New(Options{Client: tls.Client()})
	t.Cleanup(func() { _ = e.Close() })
	configure(t, e, []model.BlocklistConfig{{Name: "rotating", URL: tls.URL}}, nil, model.BlockingConfig{})
	ctx := context.Background()
	if err := e.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			q := request("child.stable.example")
			q.Qtype = dns.TypeHTTPS
			for {
				select {
				case <-done:
					return
				default:
					if v := e.Match(q); v.Action != model.FilterBlock || v.Rule != "||stable.example^" {
						t.Errorf("unstable verdict %+v", v)
						return
					}
				}
			}
		})
	}
	defer func() {
		close(done)
		readers.Wait()
	}()
	for range 20 {
		if err := e.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRefreshLoop(t *testing.T) {
	first := make(chan struct{})
	attempted := make(chan string, 8)
	closed := make(chan struct{})
	var count atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		attempted <- r.URL.Host
		if count.Add(1) == 1 {
			close(first)
			return nil, model.ErrNoEgress
		}
		if r.URL.Host == "cancel.example" {
			<-r.Context().Done()
			close(closed)
			return nil, r.Context().Err()
		}
		body := "||" + r.URL.Host + "^\n"
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	e := New(Options{Client: client})
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	config := model.BlockingConfig{RefreshInterval: model.Duration(50 * time.Millisecond)}
	lists := []model.BlocklistConfig{{Name: "startup", URL: "https://startup.example"}}
	configure(t, e, lists, nil, config)
	e.Start(ctx)
	waitHost := func(host string) {
		t.Helper()
		for {
			select {
			case seen := <-attempted:
				if seen == host {
					return
				}
			case <-ctx.Done():
				t.Fatalf("waiting for %s: %v", host, ctx.Err())
			}
		}
	}
	waitHost("startup.example")
	<-first
	waitHost("startup.example") // the first failure is retried even without reconfiguration
	lists[0].URL = "https://cancel.example"
	configure(t, e, lists, nil, config)
	waitHost("cancel.example")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	default:
		t.Fatal("Close returned before the in-flight refresh was canceled")
	}
	if err := e.Refresh(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("refresh after Close = %v", err)
	}
}

func TestFileSymlinkConfinement(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(outside, []byte("||outside.example^"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	e := New(Options{BaseDir: dir})
	defer e.Close()
	configure(t, e, []model.BlocklistConfig{{Name: "symlink", URL: "file://escape"}}, nil, model.BlockingConfig{})
	if e.Refresh(context.Background()) == nil || e.Match(request("outside.example")).Action != model.FilterNone {
		t.Fatal("symlink escaped confinement")
	}
}

func TestConfigureCancelsObsoleteFetch(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "old.example" {
			close(started)
			<-r.Context().Done()
			close(canceled)
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("||new.example^"))}, nil
	})}
	e := New(Options{Client: client})
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	configure(t, e, []model.BlocklistConfig{{Name: "list", URL: "https://old.example"}}, nil, model.BlockingConfig{})
	e.Start(ctx)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("initial fetch did not start")
	}
	configure(t, e, []model.BlocklistConfig{{Name: "list", URL: "https://new.example"}}, nil, model.BlockingConfig{})
	select {
	case <-canceled:
	case <-ctx.Done():
		t.Fatal("configuration did not cancel the obsolete fetch")
	}
	if err := e.Refresh(ctx); err != nil || e.Match(request("new.example")).Action != model.FilterBlock {
		t.Fatalf("replacement list unavailable: %v", err)
	}
}

func TestFilterRefusesDefaultHTTPTransport(t *testing.T) {
	for _, client := range []*http.Client{nil, {}, {Transport: http.DefaultTransport}} {
		e := New(Options{Client: client})
		defer e.Close()
		if e.opts.Client != nil {
			t.Error("kept a client that can use the default transport")
		}
	}
}

func TestRefreshRejectsIncompleteHTTPLists(t *testing.T) {
	const oldBody, newBody = "old.example\n", "replacement.example\n"
	for _, tc := range []struct {
		name   string
		status int
		length int64
	}{
		{"partial status", http.StatusPartialContent, int64(len(newBody))},
		{"created status", http.StatusCreated, int64(len(newBody))},
		{"short body", http.StatusOK, int64(len(newBody) + 10)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refresh bool
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				if refresh {
					return &http.Response{StatusCode: tc.status, ContentLength: tc.length, Body: io.NopCloser(strings.NewReader(newBody))}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(oldBody)), Body: io.NopCloser(strings.NewReader(oldBody))}, nil
			})}
			e := New(Options{Client: client})
			t.Cleanup(func() { e.Close() })
			configure(t, e, []model.BlocklistConfig{{Name: "list", Format: "domains", URL: "https://list.example/rules"}}, nil, model.BlockingConfig{})
			if err := e.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			refresh = true
			if err := e.Refresh(t.Context()); err == nil || e.Lists()[0].LastError == "" {
				t.Error("invalid refresh did not report an error")
			}
			if e.Match(request("old.example")).Action != model.FilterBlock ||
				e.Match(request("replacement.example")).Action != model.FilterNone {
				t.Error("invalid refresh replaced the last good list")
			}
		})
	}
}

func TestRefreshRuleBudgetKeepsPreviousSnapshot(t *testing.T) {
	body := "kept.example\n"
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
	})}
	dir := t.TempDir()
	e := New(Options{Client: client, CacheDir: dir})
	e.ruleLimit = 2
	defer e.Close()
	const url = "https://example.test/list"
	configure(t, e, []model.BlocklistConfig{{Name: "list", Format: "domains", URL: url}}, nil, model.BlockingConfig{})
	if err := e.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	body = "one.example\ntwo.example\nthree.example\n"
	if err := e.Refresh(t.Context()); err == nil {
		t.Error("oversized refresh was accepted")
	}
	if got := e.Lists()[0]; got.Rules != 1 || got.LastError == "" {
		t.Errorf("stale list status lost: %+v", got)
	}
	if got := e.Match(request("kept.example")); got.Action != model.FilterBlock {
		t.Error("last good filter snapshot was replaced")
	}
	cached, err := os.ReadFile(e.cachePath(url))
	if err != nil || string(cached) != "kept.example\n" {
		t.Errorf("last good cached body was replaced: %q %v", cached, err)
	}
}
