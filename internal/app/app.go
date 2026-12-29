// Package app wires every blind-compass subsystem into a running daemon that
// implements model.Controller.
package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"

	"blind-compass/internal/archive"
	"blind-compass/internal/assistant"
	"blind-compass/internal/backup"
	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/filter"
	"blind-compass/internal/dns/reverse"
	"blind-compass/internal/dns/views"
	"blind-compass/internal/dohdot"
	"blind-compass/internal/events"
	"blind-compass/internal/ha"
	"blind-compass/internal/homelan"
	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/store"
	"blind-compass/internal/telemetry"
	"blind-compass/internal/tlsmanager"
	"blind-compass/internal/tunnelhttp"
	"blind-compass/internal/upstream"
	"blind-compass/internal/vault"
	"blind-compass/internal/vpn"
)

const (
	defaultControlAddr            = "127.0.0.1:8053"
	defaultCatalogRefreshInterval = 12 * time.Hour
	defaultListsRefreshInterval   = 12 * time.Hour
	egressWaitPollInterval        = 200 * time.Millisecond
	controlTLSPollInterval        = time.Second
)

// HomeLANOptions configures the direct LAN HTTPS console when --home-lan is set.
type HomeLANOptions struct {
	IP        netip.Addr
	Subnet    netip.Prefix
	Interface string
}

// Options configures an App instance. Zero values use production defaults.
type Options struct {
	DataDir          string
	Startup          model.StartupOptions
	ControlAddr      string // default 127.0.0.1:8053
	HomeLAN          *HomeLANOptions
	Version          string
	Logger           *slog.Logger
	AllowedHosts     []string
	SetupTokenWriter io.Writer // default os.Stderr

	// Test hooks for userspace WireGuard and tunnel timings.
	VPNBind             func() conn.Bind
	VPNHandshakeTimeout time.Duration
	VPNVerifyTimeout    time.Duration
	VPNHealthInterval   time.Duration
	VPNStallAfter       time.Duration
	VPNStaleAfter       time.Duration
	VPNRetryMin         time.Duration
	VPNRetryMax         time.Duration

	// Test hooks for upstream probes, roots, and stamp list refresh.
	UpstreamProbeNames       []string
	UpstreamSignedName       string
	UpstreamBogusName        string
	UpstreamRootCAs          *x509.CertPool
	UpstreamLookupASN        func(netip.Addr) (uint32, bool)
	UpstreamODoHConfigs      func(ctx context.Context, targetHost string) ([]byte, error)
	UpstreamODoHNow          func() time.Time
	UpstreamODoHConfirmMin   time.Duration
	UpstreamODoHConfirmMax   time.Duration
	UpstreamAdmitTimeout     time.Duration
	UpstreamMaxCandidates    int
	UpstreamConcurrency      int
	UpstreamQuarantineFor    time.Duration
	UpstreamMaintainInterval time.Duration
	UpstreamListBaseURL      string

	// DNSSECPrewarmInterval refreshes prewarmed keys. Zero uses the default;
	// negative disables prewarming.
	DNSSECPrewarmInterval time.Duration

	// Periodic refresh intervals. Zero uses the default; negative disables.
	CatalogRefreshInterval time.Duration
	ListsRefreshInterval   time.Duration

	// Test hooks for HA Pair status exchange and Peer calls.
	HAStatusInterval  time.Duration
	HAPeerTimeout     time.Duration
	HACallDeadline    time.Duration
	HAReplicationWait time.Duration
	HANow             func() time.Time
}

// App is the top-level daemon runtime implementing model.Controller.
type App struct {
	opts      Options
	log       *slog.Logger
	startedAt time.Time
	zonesDir  string

	vault        *vault.Vault
	store        *store.Store
	engine       *upstream.Engine
	pool         *vpn.Pool
	tunnelClient *http.Client
	filter       *filter.Engine
	qlog         *queryLogProxy
	reverse      *reverse.Stamper
	archive      *archive.Archive
	assistant    *assistant.Assistant
	events       events.Log
	tracing      atomic.Bool
	dnssecMu     sync.Mutex // guards dnssecLast and dnssecAt
	dnssecLast   *model.DNSSECTestResult
	dnssecAt     time.Time
	metrics      *telemetry.Metrics
	pipeline     *dnsserver.Pipeline
	dnsServer    *dnsserver.Server
	tlsMgr       *tlsmanager.Manager
	dohdotSrv    *dohdot.Server
	ddr          atomic.Pointer[ddrSnapshot]
	haMgr        *ha.Manager
	backups      *backup.Manager
	homeCert     *homelan.LoadedCert

	onboardingMu sync.Mutex
	port53Mu     sync.Mutex
	port53Cached *model.PreflightCheck
	port53At     time.Time

	tunnelFails chan string

	lifeMu     sync.Mutex
	started    bool
	closed     bool
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	watchStop  func()
	ctrlSrv    *server.Server
	ctrlLn     net.Listener
	ctrlAddr   string
	ctrlTLSURL string
	ctrlErrCh  chan error

	// reconcileMu serializes applyRevision without blocking status readers
	// across subsystem reconfiguration or HA worker shutdown.
	reconcileMu sync.Mutex

	// stateMu guards active state snapshots. Never held across blocking
	// subsystem reconfiguration or worker shutdown.
	stateMu        sync.Mutex
	applied        appliedState
	curViews       *views.Classifier
	curZones       *authzone.Engine
	curCache       *cache.Cache
	curValidator *dnssec.Validator
	storeRevision  int64
	activeRevision int64
	configError    string
	listeners      []model.ListenerStatus
	revApplied     chan struct{}
}

var (
	_ model.Controller        = (*App)(nil)
	_ model.ReleaseController = (*App)(nil)
)

// New constructs an App and opens its vault, database, and data-plane engines.
// Call Start or Run to serve listeners and begin tunnel management.
func New(opts Options) (*App, error) {
	if opts.DataDir == "" {
		return nil, errors.New("app: DataDir is required")
	}
	if opts.ControlAddr == "" {
		opts.ControlAddr = defaultControlAddr
	}
	if _, err := netip.ParseAddrPort(opts.ControlAddr); err != nil {
		return nil, fmt.Errorf("app: invalid ControlAddr %q: %w", opts.ControlAddr, err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.SetupTokenWriter == nil {
		opts.SetupTokenWriter = os.Stderr
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	zonesDir := filepath.Join(opts.DataDir, "zones")
	filterCacheDir := filepath.Join(opts.DataDir, "filter-cache")
	listsDir := filepath.Join(opts.DataDir, "lists")
	for _, dir := range []string{opts.DataDir, zonesDir, filterCacheDir, listsDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("app: create directory %s: %w", dir, err)
		}
	}

	v, err := vault.Open(filepath.Join(opts.DataDir, "vault.key"))
	if err != nil {
		return nil, fmt.Errorf("app: open vault: %w", err)
	}
	st, err := store.Open(filepath.Join(opts.DataDir, "blind-compass.db"), v)
	if err != nil {
		return nil, fmt.Errorf("app: open store: %w", err)
	}

	a := &App{
		opts:        opts,
		log:         opts.Logger,
		startedAt:   time.Now().UTC(),
		zonesDir:    zonesDir,
		vault:       v,
		store:       st,
		qlog:        &queryLogProxy{},
		archive:     archive.New(opts.DataDir, v),
		tunnelFails: make(chan string, 64),
		ctrlErrCh:   make(chan error, 1),
		revApplied:  make(chan struct{}),
	}
	a.reverse = reverse.NewStamper(a.qlog)
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.assistant = assistant.New(assistant.Options{
		Vault:        v,
		Archive:      a.archive,
		ResolveLocal: a.resolveLocalZone,
	})

	cleanupOnErr := func() {
		a.cancel()
		if a.engine != nil {
			_ = a.engine.Close()
		}
		if a.pool != nil {
			_ = a.pool.Close()
		}
		if a.filter != nil {
			_ = a.filter.Close()
		}
		if a.curCache != nil {
			a.curCache.Close()
		}
		if a.tlsMgr != nil {
			_ = a.tlsMgr.Close()
		}
		if a.dohdotSrv != nil {
			_ = a.dohdotSrv.Close()
		}
		if a.haMgr != nil {
			_ = a.haMgr.Close()
		}
		if a.backups != nil {
			_ = a.backups.Close()
		}
		a.reverse.Close()
		if ql := a.qlog.load(); ql != nil {
			_ = ql.Close()
		}
		_ = a.store.Close()
	}

	engine, err := upstream.New(upstream.Options{
		Event: a.events.Record,
		OnTunnelFailure: func(tunnelID string) {
			// Non-blocking: notify pool on dedicated worker goroutine.
			select {
			case a.tunnelFails <- tunnelID:
			default:
			}
		},
		OnBackupAnswer: func(reason string) { a.metrics.ObserveBackupAnswer(reason) },
		ODoHConfigs:      opts.UpstreamODoHConfigs,
		ODoHNow:          opts.UpstreamODoHNow,
		ODoHConfirmMin:   opts.UpstreamODoHConfirmMin,
		ODoHConfirmMax:   opts.UpstreamODoHConfirmMax,
		RootCAs:          opts.UpstreamRootCAs,
		LookupASN:        opts.UpstreamLookupASN,
		ProbeNames:       opts.UpstreamProbeNames,
		SignedName:       opts.UpstreamSignedName,
		BogusName:        opts.UpstreamBogusName,
		AdmitTimeout:     opts.UpstreamAdmitTimeout,
		MaxCandidates:    opts.UpstreamMaxCandidates,
		Concurrency:      opts.UpstreamConcurrency,
		QuarantineFor:    opts.UpstreamQuarantineFor,
		MaintainInterval: opts.UpstreamMaintainInterval,
		ListBaseURL:      opts.UpstreamListBaseURL,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("app: upstream engine: %w", err)
	}
	a.engine = engine

	pool, err := vpn.New(vpn.Options{
		Vault:            v,
		Event:            a.events.Record,
		Verifier:         engine,
		Startup:          opts.Startup,
		Logger:           opts.Logger,
		Bind:             opts.VPNBind,
		HandshakeTimeout: opts.VPNHandshakeTimeout,
		VerifyTimeout:    opts.VPNVerifyTimeout,
		HealthInterval:   opts.VPNHealthInterval,
		StallAfter:       opts.VPNStallAfter,
		StaleAfter:       opts.VPNStaleAfter,
		RetryMin:         opts.VPNRetryMin,
		RetryMax:         opts.VPNRetryMax,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("app: vpn pool: %w", err)
	}
	a.pool = pool
	a.engine.SetEgress(pool)

	// Everything the daemon looks up for itself is validated, like a client's.
	self := dnsserver.SelfResolver{Upstream: engine, Validator: engine.Validator}
	a.tunnelClient = tunnelhttp.New(pool, self, 30*time.Second)

	a.filter = filter.New(filter.Options{
		Client:   a.tunnelClient,
		CacheDir: filterCacheDir,
		BaseDir:  listsDir,
		Logger:   opts.Logger,
		OnRefresh: func(result filter.RefreshResult) {
			for _, name := range result.Refreshed {
				a.event(model.EventInfo, "lists", "refreshed", name, "The blocklist was refreshed.")
			}
			for _, name := range result.Failed {
				a.event(model.EventWarn, "lists", "failed", name, "The blocklist could not be refreshed.")
			}
		},
	})

	a.metrics = telemetry.NewMetrics(telemetry.Providers{
		Cache:    a.rawCacheStats,
		Egress:   a.pool.Status,
		Upstream: a.engine.Status,
		Filter:   a.filter.Lists,

		Protections: a.filter.Protections,
	})

	a.pipeline = dnsserver.NewPipeline(dnsserver.Components{
		Filter:   a.filter,
		Upstream: a.engine,
		Log:      a.reverse,
		Metrics:  a.metrics,
	})
	a.dnsServer = dnsserver.NewServer(a.pipeline, dnsserver.ServerOptions{})

	a.tlsMgr = tlsmanager.New(tlsmanager.Options{
		Vault:        v,
		Store:        st,
		TunnelClient: a.tunnelClient,
		TunnelDial: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			return tunnelhttp.Dial(ctx, pool, self, network, hostport)
		},
		Resolver: self,
		Logger:   opts.Logger,
		OnCertificateNames: func(names []string) {
			a.updateDDR(func(next *ddrSnapshot) { next.certNames = names })
		},
	})
	a.dohdotSrv = dohdot.New(dohdot.Options{
		TLS:     a.tlsMgr,
		Handler: a.pipeline,
	})
	a.haMgr = ha.New(ha.Options{
		Store:    a.store,
		Vault:    a.vault,
		ZonesDir: a.zonesDir,
		TLSConfig: func() *tls.Config {
			return a.tlsMgr.TLSConfig("http/1.1")
		},
		Summary:        a.nodeSummary,
		HandleCall:     a.handlePeerCall,
		HandleSCIM:     a.handleSCIMForward,
		StatusInterval: opts.HAStatusInterval,
		PeerTimeout:    opts.HAPeerTimeout,
		CallDeadline:   opts.HACallDeadline,
		Now:            opts.HANow,
		Logger:         opts.Logger,
	})
	backups, err := backup.NewManager(backup.Options{
		DataDir:    opts.DataDir,
		Store:      st,
		Vault:      v,
		AppVersion: opts.Version,
		Logger:     opts.Logger,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("app: backup manager: %w", err)
	}
	a.backups = backups

	return a, nil
}

// ApplyConfigFile applies YAML while preserving omitted authentication settings.
func (a *App) ApplyConfigFile(ctx context.Context, path string) (model.ApplyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.ApplyResult{}, fmt.Errorf("read config file: %w", err)
	}
	next, err := store.ParseYAML(data)
	if err != nil {
		return model.ApplyResult{}, err
	}
	cur, rev, err := a.store.Load(ctx)
	if err != nil {
		return model.ApplyResult{}, fmt.Errorf("load current config: %w", err)
	}
	next.Auth.PreserveOmitted(cur.Auth)
	return a.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
}

// Start brings up zones, listeners, and the control plane immediately, then
// starts the VPN pool and background tasks. It returns as soon as the local
// data plane and control server are accepting traffic.
func (a *App) Start(ctx context.Context) error {
	a.lifeMu.Lock()
	if a.closed {
		a.lifeMu.Unlock()
		return errors.New("app: already closed")
	}
	if a.started {
		a.lifeMu.Unlock()
		return errors.New("app: already started")
	}
	a.started = true
	a.lifeMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	// Watch before initial Load so no revision between Load and Watch is missed.
	revCh, unsub := a.store.Watch()
	a.lifeMu.Lock()
	a.watchStop = unsub
	a.lifeMu.Unlock()

	cfg, rev, err := a.store.Load(ctx)
	if err != nil {
		_ = a.Close()
		return fmt.Errorf("app: load initial config: %w", err)
	}

	// Startup order: local zones, views, filter, cache, pipeline, and DNS
	// listeners come up first so local traffic is served while VPN connects.
	a.applyRevision(cfg, rev, true)

	// Start TLS background tasks immediately for non-ACME modes (PEM file
	// watching, Tailscale local socket). ACME waits for healthy VPN egress.
	if cfg.TLS.Mode != "acme" {
		a.tlsMgr.Start()
	}

	if a.opts.HomeLAN != nil {
		cert, err := homelan.EnsureCertificate(a.opts.DataDir, a.opts.HomeLAN.IP, time.Now())
		if err != nil {
			_ = a.Close()
			return fmt.Errorf("app: home LAN console certificate: %w", err)
		}
		a.homeCert = cert
		if cfg.Auth.SetupRequired() {
			_ = a.ensureInitialOnboarding(ctx)
		}
	}
	a.syncOnboardingObserver(ctx)

	// Start the control HTTP server. Non-loopback binds require TLS.
	if err := a.startControlServer(cfg); err != nil {
		_ = a.Close()
		return err
	}

	a.backups.Start(a.ctx)

	// Forward non-blocking tunnel failure signals to the VPN pool.
	a.wg.Add(1)
	go a.runTunnelFailureForwarder()

	// Start userspace WireGuard pool (non-blocking; handshakes run in background).
	if err := a.pool.Start(a.ctx); err != nil {
		_ = a.Close()
		return fmt.Errorf("app: start vpn pool: %w", err)
	}
	a.event(model.EventInfo, "daemon", "started", "", "The daemon started.")

	// Start periodic tunnel-only tasks once egress is healthy.
	a.wg.Add(1)
	go a.runTunnelTasks()

	interval := a.opts.DNSSECPrewarmInterval
	if interval == 0 {
		interval = prewarmInterval
	}
	if interval > 0 {
		a.wg.Add(1)
		go a.runPrewarm(interval)
	}

	// Watch store revisions and reconcile live.
	a.wg.Add(1)
	go a.watchStore(revCh)

	return nil
}

// Run starts the daemon and blocks until ctx is canceled, Close is called, or
// the control server fails unexpectedly. It always performs an orderly Close.
func (a *App) Run(ctx context.Context) error {
	if err := a.Start(ctx); err != nil {
		return err
	}
	var runErr error
	select {
	case <-ctx.Done():
	case <-a.ctx.Done():
	case err := <-a.ctrlErrCh:
		runErr = err
	}
	closeErr := a.Close()
	if runErr != nil {
		return runErr
	}
	return closeErr
}

// Close shuts down every subsystem in order and waits for all goroutines.
func (a *App) Close() error {
	a.lifeMu.Lock()
	if a.closed {
		a.lifeMu.Unlock()
		return nil
	}
	a.closed = true
	watchStop := a.watchStop
	ctrlSrv := a.ctrlSrv
	ctrlLn := a.ctrlLn
	a.lifeMu.Unlock()

	a.cancel()
	if watchStop != nil {
		watchStop()
	}

	var errs []error
	if ctrlSrv != nil {
		if err := ctrlSrv.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	} else if ctrlLn != nil {
		_ = ctrlLn.Close()
	}

	if err := a.dohdotSrv.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := a.dnsServer.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := a.haMgr.Close(); err != nil {
		errs = append(errs, err)
	}
	if a.backups != nil {
		if err := a.backups.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := a.tlsMgr.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := a.filter.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := a.pool.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := a.engine.Close(); err != nil {
		errs = append(errs, err)
	}

	a.wg.Wait()

	a.stateMu.Lock()
	curCache := a.curCache
	a.curCache = nil
	a.stateMu.Unlock()
	if curCache != nil {
		curCache.Close()
	}
	a.reverse.Close()
	if ql := a.qlog.swap(nil); ql != nil {
		if err := ql.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	a.assistant.Close()
	a.archive.Close()
	if err := a.store.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (a *App) startControlServer(cfg *model.Config) error {
	ap, err := netip.ParseAddrPort(a.opts.ControlAddr)
	if err != nil {
		return fmt.Errorf("app: parse control address: %w", err)
	}

	setupPath := filepath.Join(a.opts.DataDir, "setup-token")
	if !cfg.Auth.SetupRequired() {
		if err := os.Remove(setupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("app: remove setup token file: %w", err)
		}
	}

	bind := ap
	var tlsCfg *tls.Config
	if a.homeCert != nil {
		tlsCfg = a.homeLANControlTLSConfig()
	} else if !ap.Addr().IsLoopback() {
		var ready bool
		tlsCfg, ready = a.controlTLSConfig()
		if !ready {
			if cfg.TLS.Mode != "acme" {
				return fmt.Errorf("app: refusing non-loopback control address %s without a ready TLS certificate", a.opts.ControlAddr)
			}
			bind = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ap.Port())
		}
	}

	var setupToken string
	if cfg.Auth.SetupRequired() {
		setupToken = generateSetupToken()
	}

	srv, err := server.New(server.Options{
		Controller:      a,
		ResolveLocal:    a.resolveLocalZone,
		Archive:         a.archive,
		Assistant:       a.assistant,
		Vault:           a.vault,
		Logger:          a.log,
		AllowedHosts:    a.opts.AllowedHosts,
		SetupToken:      setupToken,
		SetupTokenPath:  setupPath,
		ReplicationWait: a.opts.HAReplicationWait,
	})
	if err != nil {
		return fmt.Errorf("app: control server: %w", err)
	}

	ln, err := net.Listen("tcp", bind.String())
	if err != nil {
		_ = srv.Close()
		return fmt.Errorf("app: listen control %s: %w", bind, err)
	}
	// Written only once the address is ours: a second daemon started by mistake
	// must not replace the token of the running one.
	if setupToken != "" {
		if err := writeSetupToken(setupPath, setupToken); err != nil {
			_ = ln.Close()
			_ = srv.Close()
			return fmt.Errorf("app: write setup token file: %w", err)
		}
	}
	actual := ln.Addr().(*net.TCPAddr).AddrPort()
	serveLn := ln
	if tlsCfg != nil {
		serveLn = tls.NewListener(ln, tlsCfg)
	}

	a.lifeMu.Lock()
	if a.closed {
		a.lifeMu.Unlock()
		_ = ln.Close()
		_ = srv.Close()
		return net.ErrClosed
	}
	a.ctrlSrv = srv
	if a.homeCert != nil {
		a.ctrlTLSURL = "https://" + actual.String()
	}
	a.serveControl(serveLn)
	if bind != ap {
		target := netip.AddrPortFrom(ap.Addr(), actual.Port())
		a.log.Warn("control API is listening only on loopback while waiting for an ACME certificate",
			"address", actual, "tls_address", target)
		a.wg.Go(func() { a.promoteControlTLS(actual, target) })
	}
	a.lifeMu.Unlock()

	if a.opts.HomeLAN != nil && a.homeCert != nil {
		fp, selfSigned := a.activeConsoleCertInfo()
		a.log.Info(model.FullProductName+" LAN HTTPS console listening",
			"url", "https://"+actual.String(),
			"sha256_fingerprint", fp,
			"self_signed", selfSigned)
		if setupToken != "" {
			a.log.Info("first-run setup required; retrieve one-time token locally with blind-compassctl setup-token")
		}
		return nil
	}

	if setupToken != "" {
		_, _ = fmt.Fprintf(a.opts.SetupTokenWriter, "blind-compass: first-run setup token file (one-time use): %s\n", setupPath)
		if stderr, ok := a.opts.SetupTokenWriter.(*os.File); ok {
			if _, err := unix.IoctlGetWinsize(int(stderr.Fd()), unix.TIOCGWINSZ); err == nil {
				_, _ = fmt.Fprintf(stderr, "blind-compass: first-run setup token (one-time use): %s\n", setupToken)
			}
		}
	}
	return nil
}

// serveControl publishes the listener and starts serving it with lifeMu held.
func (a *App) serveControl(ln net.Listener) {
	a.ctrlLn, a.ctrlAddr = ln, ln.Addr().String()
	a.wg.Go(func() {
		if err := a.ctrlSrv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) && a.ctx.Err() == nil {
			select {
			case a.ctrlErrCh <- fmt.Errorf("control server: %w", err):
			default:
			}
		}
	})
}

func (a *App) promoteControlTLS(loopback, target netip.AddrPort) {
	tick := time.NewTicker(controlTLSPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-tick.C:
			if cfg, ready := a.controlTLSConfig(); ready && a.bindControlTLS(cfg, loopback, target) {
				return
			}
		}
	}
}

func (a *App) bindControlTLS(cfg *tls.Config, loopback, target netip.AddrPort) bool {
	a.lifeMu.Lock()
	defer a.lifeMu.Unlock()
	if a.closed {
		return true
	}
	// A wildcard bind overlaps the loopback socket on the same port.
	if target.Addr().IsUnspecified() && a.ctrlLn != nil {
		_ = a.ctrlLn.Close()
		a.ctrlLn, a.ctrlAddr = nil, ""
	}
	ln, err := net.Listen("tcp", target.String())
	if err != nil {
		a.log.Warn("could not bind the TLS control API", "address", target, "error", err)
		if a.ctrlLn == nil {
			fallback, err := net.Listen("tcp", loopback.String())
			if err != nil {
				a.log.Warn("could not restore the loopback control API", "address", loopback, "error", err)
			} else {
				a.serveControl(fallback)
			}
		}
		return false
	}
	if a.ctrlLn != nil {
		_ = a.ctrlLn.Close()
	}
	a.serveControl(tls.NewListener(ln, cfg))
	a.log.Info("control API is listening with TLS", "address", a.ctrlAddr)
	return true
}

// controlTLSConfig returns a TLS config for a non-loopback control listener
// when the TLS manager has a ready certificate.
func (a *App) controlTLSConfig() (*tls.Config, bool) {
	st := a.tlsMgr.Status()
	if st.Mode == "" || st.NotAfter.IsZero() {
		return nil, false
	}
	return a.tlsMgr.TLSConfig("h2", "http/1.1"), true
}

func writeSetupToken(path, token string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".setup-token-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	_, writeErr := io.WriteString(file, token+"\n")
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func generateSetupToken() string {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

// ControlAddr returns the bound ip:port of the control HTTP server once started.
func (a *App) ControlAddr() string {
	a.lifeMu.Lock()
	defer a.lifeMu.Unlock()
	return a.ctrlAddr
}

// ListenerAddr returns the bound address of a named listener ("udp", "tcp", "dot", or "doh").
func (a *App) ListenerAddr(name, transport string) net.Addr {
	switch transport {
	case "dot", "doh":
		return a.dohdotSrv.Addr(name)
	default:
		return a.dnsServer.Addr(name, transport)
	}
}

// HAAddr returns the bound management address when HA is in primary mode.
func (a *App) HAAddr() net.Addr {
	return a.haMgr.Addr()
}

// HACAPEM returns the generated HA primary CA PEM, if any.
func (a *App) HACAPEM() string {
	return a.haMgr.CAPEM()
}

func (a *App) runTunnelFailureForwarder() {
	defer a.wg.Done()
	for {
		select {
		case <-a.ctx.Done():
			return
		case id := <-a.tunnelFails:
			a.pool.ReportFailure(id)
		}
	}
}

func (a *App) watchStore(revCh <-chan int64) {
	defer a.wg.Done()
	for {
		select {
		case <-a.ctx.Done():
			return
		case _, ok := <-revCh:
			if !ok {
				return
			}
			cfg, rev, err := a.store.Load(a.ctx)
			if err != nil {
				if a.ctx.Err() != nil {
					return
				}
				a.log.Error("failed to load configuration revision", "error", err)
				a.event(model.EventError, "config", "failed", "", "Settings could not be loaded.")
				continue
			}
			a.applyRevision(cfg, rev, false)
			if !cfg.Auth.SetupRequired() {
				if err := os.Remove(filepath.Join(a.opts.DataDir, "setup-token")); err != nil && !errors.Is(err, os.ErrNotExist) {
					a.log.Warn("remove completed setup token file", "error", err)
				}
			}
		}
	}
}

// runTunnelTasks waits until VPN egress is healthy, then starts ACME/TLS
// refresh (if not already started), filter list refresh, and periodic Mullvad
// catalog and stamp list refreshes through the tunnel HTTP client only.
func (a *App) runTunnelTasks() {
	defer a.wg.Done()
	if !a.waitEgressHealthy() {
		return
	}
	a.tlsMgr.Start()
	a.filter.Start(a.ctx)

	catInterval := a.opts.CatalogRefreshInterval
	if catInterval == 0 {
		catInterval = defaultCatalogRefreshInterval
	}
	listInterval := a.opts.ListsRefreshInterval
	if listInterval == 0 {
		listInterval = defaultListsRefreshInterval
	}

	if catInterval > 0 {
		a.wg.Add(1)
		go a.periodicTunnelTask("mullvad catalog", catInterval, func(ctx context.Context) error {
			return a.pool.RefreshCatalog(ctx, a.tunnelClient)
		})
	}
	if listInterval > 0 {
		a.wg.Add(1)
		go a.periodicTunnelTask("upstream stamp lists", listInterval, func(ctx context.Context) error {
			err := a.engine.RefreshLists(ctx, a.tunnelClient)
			if err == nil {
				a.event(model.EventInfo, "lists", "refreshed", "Signed relay lists", "The signed relay lists were refreshed.")
			} else if a.ctx.Err() == nil {
				a.event(model.EventWarn, "lists", "failed", "Signed relay lists", "The signed relay lists could not be refreshed.")
			}
			return err
		})
	}
}

func (a *App) waitEgressHealthy() bool {
	if a.pool.Status().Healthy {
		return true
	}
	tick := time.NewTicker(egressWaitPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return false
		case <-tick.C:
			if a.pool.Status().Healthy {
				return true
			}
		}
	}
}

func (a *App) periodicTunnelTask(name string, base time.Duration, fn func(context.Context) error) {
	defer a.wg.Done()
	timer := time.NewTimer(jitterDuration(base))
	defer timer.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-timer.C:
			if a.pool.Status().Healthy {
				ctx, cancel := context.WithTimeout(a.ctx, 45*time.Second)
				err := fn(ctx)
				cancel()
				if err != nil && a.ctx.Err() == nil {
					a.log.Warn("periodic tunnel refresh failed", "task", name, "error", err)
				}
			}
			timer.Reset(jitterDuration(base))
		}
	}
}

// jitterDuration returns a crypto/rand uniform duration in [0.85*d, 1.15*d].
func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	spread := d * 3 / 20 // 15%
	if spread <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(2*spread)+1))
	if err != nil {
		return d
	}
	return d - spread + time.Duration(n.Int64())
}

// queryLogProxy provides a stable model.QueryLog handle while allowing the
// underlying telemetry.QueryLog to be swapped when persistence settings change.
type queryLogProxy struct {
	ptr      atomic.Pointer[telemetry.QueryLog]
	rate     lookupRate
	observer lanObserver
}

func (p *queryLogProxy) load() *telemetry.QueryLog { return p.ptr.Load() }

func (p *queryLogProxy) swap(next *telemetry.QueryLog) *telemetry.QueryLog {
	return p.ptr.Swap(next)
}

func (p *queryLogProxy) Record(e model.QueryEvent) {
	now := time.Now()
	p.rate.record(now)
	if p.observer.active.Load() && e.Transport != "simulate" && e.Source != model.SourceRefused {
		at := e.Time
		if at.IsZero() {
			at = now
		}
		p.observer.record(e.Listener, e.Client, at)
	}
	if ql := p.ptr.Load(); ql != nil {
		ql.Record(e)
	}
}

func (p *queryLogProxy) Recent(limit int) []model.QueryEvent {
	if ql := p.ptr.Load(); ql != nil {
		return ql.Recent(limit)
	}
	return nil
}

func (p *queryLogProxy) Subscribe(buffer int) (<-chan model.QueryEvent, func()) {
	if ql := p.ptr.Load(); ql != nil {
		return ql.Subscribe(buffer)
	}
	ch := make(chan model.QueryEvent)
	close(ch)
	return ch, func() {}
}
