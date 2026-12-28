// Package server is the REST API (/api/v1) and embedded web UI. It sees the
// daemon only through model.Controller and writes config only via Store().Apply.
package server

import (
	"context"
	"crypto/cipher"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/archive"
	"blind-compass/internal/assistant"
	"blind-compass/internal/model"
	"blind-compass/internal/oidc"
)

//go:embed all:dist
var distFS embed.FS

type Options struct {
	Controller   model.Controller
	Archive      *archive.Archive
	Assistant    *assistant.Assistant
	Vault        model.SecretVault
	ResolveLocal func(host string) []netip.Addr
	Logger       *slog.Logger
	// AllowedHosts extends the Host allow-list (names or IPs, without port).
	// Requests for one of them that arrive from loopback are taken to come from
	// a reverse proxy, whose X-Forwarded-For and X-Forwarded-Proto are believed.
	AllowedHosts []string
	// SetupToken is the one-time first-run token. Empty disables setup.
	SetupToken string
	// SetupTokenPath is removed after setup commits.
	SetupTokenPath   string
	SessionIdle      time.Duration    // default 30m
	SessionMax       time.Duration    // default 12h
	ReplicationWait  time.Duration    // default 15s
	PausePeerTimeout time.Duration    // default 10s
	Now              func() time.Time // test clock
}

type Server struct {
	opts    Options
	ctl     model.Controller
	log     *slog.Logger
	mux     *http.ServeMux
	peerMux *http.ServeMux
	http    *http.Server
	ctx     context.Context // ends long-lived streams on Close
	cancel  context.CancelFunc

	mu         sync.Mutex
	boundHost  string
	sessions   map[string]*session
	throttle   map[string]*attempts
	tokenUsed  map[string]time.Time
	setupToken string
	streams    int

	oidcClients *oidc.Clients
	oidcFlow    cipher.AEAD
	logoutMu    sync.Mutex
	logoutIDs   map[[32]byte]time.Time
	authChanged chan struct{}

	setupMu sync.Mutex
	hashing chan struct{} // bounds concurrent password hashing memory
}

func New(o Options) (*Server, error) {
	if o.Controller == nil || o.Vault == nil {
		return nil, errors.New("server requires a controller and a vault")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.SessionIdle <= 0 {
		o.SessionIdle = 30 * time.Minute
	}
	if o.SessionMax <= 0 {
		o.SessionMax = 12 * time.Hour
	}
	if o.ReplicationWait <= 0 {
		o.ReplicationWait = defaultReplicationWait
	}
	if o.PausePeerTimeout <= 0 {
		o.PausePeerTimeout = defaultPausePeerTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ui, err := fs.Sub(distFS, "dist")
	if err != nil {
		return nil, err
	}
	flow, err := newOIDCFlowCipher()
	if err != nil {
		return nil, err
	}
	s := &Server{
		oidcClients: oidc.NewClients(o.ResolveLocal), oidcFlow: flow,
		logoutIDs: make(map[[32]byte]time.Time), authChanged: make(chan struct{}),
		opts: o, ctl: o.Controller, log: o.Logger, mux: http.NewServeMux(),
		sessions: map[string]*session{}, throttle: map[string]*attempts{},
		tokenUsed: map[string]time.Time{}, setupToken: o.SetupToken,
		hashing: make(chan struct{}, 2),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.routes(http.FileServerFS(ui))
	changes, stop := s.ctl.Store().WatchSCIM()
	go func() {
		defer stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case _, open := <-changes:
				if !open {
					return
				}
				s.sweepSessions(s.ctx)
			}
		}
	}()
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(o.Logger.Handler(), slog.LevelDebug),
	}
	return s, nil
}

// Serve blocks until Close. The caller chooses the listener (and TLS).
func (s *Server) Serve(l net.Listener) error {
	if host, _, err := net.SplitHostPort(l.Addr().String()); err == nil {
		s.mu.Lock()
		s.boundHost = canonicalHost(host)
		s.mu.Unlock()
	}
	err := s.http.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Close() error {
	s.cancel()
	s.oidcClients.Close()
	return s.http.Close()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if s.secure(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/metrics" {
		h.Set("Cache-Control", "no-store")
	}
	if !s.hostAllowed(r) {
		fail(w, http.StatusMisdirectedRequest, "host not allowed")
		return
	}
	// No CORS: a cross-origin caller gets no headers, and writes are refused.
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		// A plain-HTTP page of the same name is another origin when we serve TLS.
		if err != nil || !strings.EqualFold(u.Host, r.Host) || (u.Scheme != "https" && s.secure(r)) {
			fail(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func canonicalHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return h
}

// proxied reports whether r came through a local reverse proxy that serves one
// of the names the operator allowed.
func (s *Server) proxied(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().Unmap().IsLoopback() {
		return false
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	return s.listedHost(canonicalHost(host))
}

func (s *Server) listedHost(host string) bool {
	return slices.ContainsFunc(s.opts.AllowedHosts, func(h string) bool { return canonicalHost(h) == host })
}

// secure reports whether the browser's connection uses TLS.
func (s *Server) secure(r *http.Request) bool {
	return r.TLS != nil || (s.proxied(r) && lastForwarded(r, "X-Forwarded-Proto") == "https")
}

// lastForwarded returns the last entry of a forwarding header: the only one the
// proxy itself wrote.
func lastForwarded(r *http.Request, header string) string {
	entries := strings.Split(strings.Join(r.Header.Values(header), ","), ",")
	return strings.TrimSpace(entries[len(entries)-1])
}

// hostAllowed defeats DNS rebinding: an attacker's name that resolves to us is
// not on the list.
func (s *Server) hostAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	host = canonicalHost(host)
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.IsLoopback() {
			return true
		}
		// With a wildcard bind, the address this connection arrived on counts.
		if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if lh, _, err := net.SplitHostPort(local.String()); err == nil && canonicalHost(lh) == host {
				return true
			}
		}
	}
	s.mu.Lock()
	bound := s.boundHost
	s.mu.Unlock()
	if host == bound && bound != "0.0.0.0" && bound != "::" {
		return true
	}
	if s.listedHost(host) {
		return true
	}
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		return false
	}
	if d := canonicalHost(cfg.Site.BaseDomain); d != "" && host == "compass."+d {
		return true
	}
	for _, d := range append(s.ctl.TLSStatus().Names, cfg.TLS.Domains...) {
		if !strings.Contains(d, "*") && canonicalHost(d) == host {
			return true
		}
	}
	return false
}
