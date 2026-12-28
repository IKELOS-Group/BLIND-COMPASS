package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestForwardedHeadersNeedLoopbackAndAllowedHost(t *testing.T) {
	s := &Server{opts: Options{AllowedHosts: []string{"dns.mgmt.example.com"}}}
	for _, tc := range []struct {
		name, peer, host, forwarded string
		secure                      bool
		key                         string
	}{
		{"proxy", "127.0.0.1:4000", "dns.mgmt.example.com", "100.64.0.9", true, "100.64.0.9"},
		{"proxy with port", "[::1]:4000", "DNS.mgmt.example.com:443", "100.64.0.9", true, "100.64.0.9"},
		{"client-supplied entry", "127.0.0.1:4000", "dns.mgmt.example.com", "1.2.3.4, 100.64.0.9", true, "100.64.0.9"},
		{"IPv6 client", "127.0.0.1:4000", "dns.mgmt.example.com", "2001:db8::1", true, "2001:db8::/64"},
		{"garbage", "127.0.0.1:4000", "dns.mgmt.example.com", "nonsense", true, "127.0.0.1"},
		{"remote peer", "192.0.2.7:4000", "dns.mgmt.example.com", "100.64.0.9", false, "192.0.2.7"},
		{"SSH tunnel", "127.0.0.1:4000", "127.0.0.1:8053", "100.64.0.9", false, "127.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr, r.Host = tc.peer, tc.host
		r.Header.Set("X-Forwarded-For", tc.forwarded)
		r.Header.Set("X-Forwarded-Proto", "https")
		if got := s.secure(r); got != tc.secure {
			t.Errorf("%s: secure = %v", tc.name, got)
		}
		if got := s.clientKey(r); got != tc.key {
			t.Errorf("%s: client key = %q, want %q", tc.name, got, tc.key)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr, r.Host = "127.0.0.1:4000", "dns.mgmt.example.com"
	r.Header.Set("X-Forwarded-Proto", "http")
	if s.secure(r) {
		t.Error("plain HTTP at the proxy counted as secure")
	}
	r.Header.Add("X-Forwarded-Proto", "https")
	if !s.secure(r) {
		t.Error("a client-supplied entry hid the proxy's own")
	}
}

func TestPlainHTTPOriginIsCrossOriginBehindTLS(t *testing.T) {
	s := &Server{opts: Options{AllowedHosts: []string{"dns.mgmt.example.com"}}, mux: http.NewServeMux()}
	for origin, want := range map[string]int{"https://dns.mgmt.example.com": 404, "http://dns.mgmt.example.com": 403} {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
		r.RemoteAddr, r.Host = "127.0.0.1:4000", "dns.mgmt.example.com"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: status %d, want %d", origin, w.Code, want)
		}
	}
}
