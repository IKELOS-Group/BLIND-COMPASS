package ha

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
	"golang.org/x/crypto/bcrypt"
)

const testToken = model.Secret("loopback integration test cluster token")

type watchedStore struct {
	*store.Store
	watchers atomic.Int32
}

func (s *watchedStore) Watch() (<-chan int64, func()) {
	ch, stop := s.Store.Watch()
	s.watchers.Add(1)
	return ch, func() {
		stop()
		s.watchers.Add(-1)
	}
}

func newStore(t *testing.T, key byte) (*watchedStore, *vault.Vault) {
	t.Helper()
	return newStoreIn(t, key, t.TempDir())
}

func newStoreIn(t *testing.T, key byte, dir string) (*watchedStore, *vault.Vault) {
	t.Helper()
	v, err := vault.NewFromKey(bytes.Repeat([]byte{key}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(dir, "test.db"), v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &watchedStore{Store: s}, v
}

func load(t *testing.T, s model.ConfigStore) (*model.Config, int64) {
	t.Helper()
	cfg, rev, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return cfg, rev
}

func TestPrimarySharedApplyRequiresAdminForDNSSEC(t *testing.T) {
	s, _ := newStore(t, 1)
	cfg, rev := load(t, s)
	next := cfg.Clone()
	next.DNSSEC.Validate = new(false)
	p := &primary{authenticator: authenticator{store: s}}
	res := p.applyAuthChecked(t.Context(), cfg, next, rev, "apply", "", "", false)
	if res.Status != http.StatusForbidden || !strings.Contains(res.Error, "DNSSEC") {
		t.Fatalf("apply scope result = %+v, want DNSSEC forbidden", res)
	}
	res = p.applyAuthChecked(t.Context(), cfg, next, rev, "admin", "", "", false)
	if res.Status != http.StatusOK || !res.Changed {
		t.Fatalf("admin scope result = %+v, want successful change", res)
	}
}

func apply(t *testing.T, s model.ConfigStore, cfg *model.Config) int64 {
	t.Helper()
	result, err := s.Apply(t.Context(), cfg, model.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return result.Revision
}

// listenNonEphemeral binds a free loopback TCP port outside the OS ephemeral
// range (32768-60999 on Linux) so concurrent :0 binds and outbound dials cannot
// steal the port across a close-and-rebind.
func listenNonEphemeral(t *testing.T) net.Listener {
	t.Helper()
	const base, span = 20000, 12000
	start := rand.IntN(span)
	for i := range span {
		port := base + (start+i)%span
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln
		}
	}
	t.Fatal("no free non-ephemeral loopback port available")
	return nil
}

func reserveNonEphemeralAddr(t *testing.T) string {
	t.Helper()
	ln := listenNonEphemeral(t)
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func start(t *testing.T, opts Options, cfg model.HAConfig) *Manager {
	t.Helper()
	m := New(opts)
	t.Cleanup(func() { m.Close() })
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	return m
}

func await(t *testing.T, timeout time.Duration, description string, ready func() bool) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-timer.C:
			t.Fatal(description)
		case <-ticker.C:
		}
	}
}

func key(value byte) model.Secret {
	return model.Secret(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32)))
}

func profile(name string, private model.Secret, address string) model.WireGuardProfile {
	return model.WireGuardProfile{
		Name: name, Operator: "test", Endpoint: "127.0.0.1:51820", PrivateKey: private,
		PublicKey: string(key(9)), Addresses: []string{address},
	}
}

func assertSecret(t *testing.T, v *vault.Vault, sealed model.Secret, aad string, want model.Secret) {
	t.Helper()
	plain, err := v.Open(sealed, aad)
	if err != nil || !bytes.Equal(plain, []byte(want)) {
		t.Fatalf("sealed %s did not open to expected value: %v", aad, err)
	}
}

func TestReplication(t *testing.T) {
	dir := t.TempDir()
	zonesDir := filepath.Join(dir, "zones")
	if err := os.Mkdir(zonesDir, 0700); err != nil {
		t.Fatal(err)
	}
	source, v1 := newStoreIn(t, 1, dir)
	destination, v2 := newStore(t, 2)
	p, _ := load(t, source)
	p.Site = model.SiteConfig{Name: "primary", BaseDomain: "example.test"}
	p.HA = model.HAConfig{Mode: model.HAPrimary, ListenAddress: "127.0.0.1:1", Token: testToken}
	p.Listeners = append(p.Listeners, model.ListenerConfig{Name: "other", Address: "127.0.0.1:0"})
	p.Views = []model.ViewConfig{
		{Name: "restricted", Listeners: []string{"other"}},
		{Name: "shared", Listeners: []string{"dns", "other"}},
	}
	zoneFile := filepath.Join(zonesDir, "test.zone")
	if err := os.WriteFile(zoneFile, []byte("$ORIGIN sub.example.test.\n$TTL 900\nfile IN A 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p.Zones = []model.ZoneConfig{
		{Name: "example.test", File: "test.zone", Raw: "raw IN A 192.0.2.2\n", Records: []model.RecordConfig{
			{Name: "private", Type: "A", Value: "192.0.2.3", Views: []string{"restricted"}},
		}},
		{Name: "private.test", Views: []string{"restricted"}},
	}
	p.Blocklists = []model.BlocklistConfig{
		{Name: "shared", URL: "https://example.test/list", Views: []string{"shared", "restricted"}},
		{Name: "private", URL: "https://example.test/list", Views: []string{"restricted"}},
	}
	p.Rules = []model.RuleConfig{{Rule: "||example.test^", Views: []string{"shared", "restricted"}}}
	p.Blocking.Mode = "nxdomain"
	p.Protections.Enabled = []string{"tunneling", "from-a-newer-peer"}
	p.ReverseResolvers = []model.ReverseResolverConfig{
		{Address: "127.0.0.1:5467", CIDRs: []string{"10.110.20.0/24"}}, // Matches the Secondary's listener.
		{Address: "[fd00::1]"},
	}
	p.Cache.MaxEntries = 4000
	p.DNSSEC.Validate = new(false)
	p.DNSSEC.NegativeTrustAnchors = []string{"corp.example"}
	p.Upstream.PoolSize = 3
	p.VPN.Mode = model.EgressScatter
	p.VPN.MinInterval = model.Duration(time.Minute)
	p.VPN.Profiles = []model.WireGuardProfile{
		profile("replicated", key(3), "10.0.0.1/32"),
		profile("override", key(4), "10.0.0.2/32"),
	}
	p.VPN.Profiles[1].PresharedKey = key(5)
	p.VPN.Mullvad = &model.MullvadConfig{PrivateKey: key(6), Addresses: []string{"10.0.0.3/32"}, Countries: []string{"se"}}
	primaryRevision := apply(t, source, p)
	p, _ = load(t, source)
	primaryConfig := p.HA
	primaryConfig.ListenAddress = reserveNonEphemeralAddr(t)
	options := Options{Store: source, Vault: v1, ZonesDir: zonesDir, TLSConfig: func() *tls.Config {
		return &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("managed certificate unavailable")
		}}
	}}
	primary := start(t, options, primaryConfig)
	address := primary.Addr().String()
	ca := primary.CAPEM()
	stored, err := source.KVList(t.Context(), "ha")
	if err != nil || len(stored) != 1 {
		t.Fatalf("expected one persisted primary identity: %v", err)
	}
	for _, value := range stored {
		if !model.Secret(value).IsSealed() || bytes.Contains(value, []byte("PRIVATE KEY")) {
			t.Fatal("primary TLS identity was not sealed")
		}
	}

	local, _ := load(t, destination)
	local.Listeners[0].Address = "127.0.0.1:5467"
	local.HA = model.HAConfig{Mode: model.HASecondary, PrimaryURL: "https://" + address, CAPEM: ca, Token: testToken}
	local.TLS.Domains = []string{"local.example.test"}
	local.TLS.KeyPEM = "local TLS key"
	local.Telemetry.RingSize = 64
	hash, err := bcrypt.GenerateFromPassword([]byte("local-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	local.Auth.Users = []model.UserConfig{{Username: "local-only", PasswordHash: model.Secret(hash)}}
	local.VPN.Profiles = []model.WireGuardProfile{profile("override", key(7), "10.0.1.1/32")}
	local.VPN.Mullvad = &model.MullvadConfig{PrivateKey: key(8), Addresses: []string{"10.0.1.2/32"}}
	apply(t, destination, local)
	if err := destination.KVPut(t.Context(), "test", "only-local", []byte("local")); err != nil {
		t.Fatal(err)
	}
	local, _ = load(t, destination)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	secondary := start(t, Options{Store: destination, Vault: v2}, local.HA)
	waitRevision := func(rev int64, timeout time.Duration) {
		t.Helper()
		await(t, timeout, "secondary did not apply primary revision in time", func() bool {
			status := secondary.Status()
			return status.Connected && status.PrimaryRevision == rev
		})
	}
	waitRevision(primaryRevision, 3*time.Second)

	got, _ := load(t, destination)
	if !reflect.DeepEqual(got.DNSSEC, p.DNSSEC) {
		t.Fatalf("DNSSEC settings did not replicate: %+v", got.DNSSEC)
	}
	if got.Site != p.Site || got.Blocking != p.Blocking || got.Cache != p.Cache || !reflect.DeepEqual(got.Protections, p.Protections) || !reflect.DeepEqual(got.Upstream, p.Upstream) {
		t.Fatal("replicated settings differ from the primary")
	}
	if !reflect.DeepEqual(got.ReverseResolvers, p.ReverseResolvers) {
		t.Fatalf("replicated reverse resolvers = %+v, want %+v", got.ReverseResolvers, p.ReverseResolvers)
	}
	if !reflect.DeepEqual(got.Listeners, local.Listeners) || got.HA != local.HA || got.Telemetry != local.Telemetry ||
		!reflect.DeepEqual(got.TLS, local.TLS) {
		t.Fatal("replication replaced a local setting")
	}
	if !reflect.DeepEqual(got.Auth, p.Auth) {
		t.Fatal("the Primary's empty auth configuration did not replace Secondary accounts")
	}
	value, err := destination.KVGet(t.Context(), "test", "only-local")
	if err != nil || string(value) != "local" {
		t.Fatal("replication changed local KV data")
	}
	if len(got.Views) != 1 || got.Views[0].Name != "shared" || !reflect.DeepEqual(got.Views[0].Listeners, []string{"dns"}) ||
		!strings.Contains(secondary.Status().LastError, `view "restricted" references missing listener "other"`) {
		t.Fatalf("missing listener was not reported and scoped safely: %+v", got.Views)
	}
	if len(got.Zones) != 1 || got.Zones[0].File != "" || len(got.Zones[0].Records) != 0 ||
		!strings.Contains(got.Zones[0].Raw, "file.sub.example.test.\t900") ||
		!strings.Contains(got.Zones[0].Raw, "raw.example.test.\t300") {
		t.Fatalf("zone was not inlined with its own origin and TTL: %+v", got.Zones)
	}
	if len(got.Blocklists) != 1 || !reflect.DeepEqual(got.Blocklists[0].Views, []string{"shared"}) ||
		len(got.Rules) != 1 || !reflect.DeepEqual(got.Rules[0].Views, []string{"shared"}) {
		t.Fatal("scoped rules or blocklists were widened")
	}
	if got.VPN.Profiles[0].PrivateKey == p.VPN.Profiles[0].PrivateKey {
		t.Fatal("secondary received primary's vault envelope")
	}
	assertSecret(t, v2, got.VPN.Profiles[0].PrivateKey, model.AADWireGuardPrivateKey, key(3))
	assertSecret(t, v2, got.VPN.Profiles[1].PrivateKey, model.AADWireGuardPrivateKey, key(7))
	assertSecret(t, v2, got.VPN.Profiles[1].PresharedKey, model.AADWireGuardPSK, key(5))
	assertSecret(t, v2, got.VPN.Mullvad.PrivateKey, model.AADWireGuardPrivateKey, key(8))
	if !reflect.DeepEqual(got.VPN.Profiles[1].Addresses, local.VPN.Profiles[0].Addresses) ||
		!reflect.DeepEqual(got.VPN.Mullvad.Addresses, local.VPN.Mullvad.Addresses) ||
		!reflect.DeepEqual(got.VPN.Mullvad.Countries, p.VPN.Mullvad.Countries) ||
		got.VPN.Mode != p.VPN.Mode || got.VPN.MinInterval != p.VPN.MinInterval {
		t.Fatal("VPN replication or local device overrides were lost")
	}

	p.Site.Name = "updated"
	p.ReverseResolvers = nil
	waitRevision(apply(t, source, p), time.Second)
	got, lastLocalRevision := load(t, destination)
	if got.Site.Name != p.Site.Name {
		t.Fatal("secondary did not apply changed site")
	}
	if len(got.ReverseResolvers) != 0 {
		t.Fatalf("secondary retained deleted reverse resolvers: %+v", got.ReverseResolvers)
	}

	// Only the primary's local state changes. A snapshot can be reapplied
	// without advancing the secondary's revision, including its secrets.
	p.Telemetry.RingSize++
	waitRevision(apply(t, source, p), time.Second)
	_, unchanged := load(t, destination)
	if unchanged != lastLocalRevision {
		t.Fatal("a no-op snapshot advanced the local revision")
	}

	p.Site.Name = "unreadable-file"
	apply(t, source, p)
	if err := os.Rename(zoneFile, zoneFile+".offline"); err != nil {
		t.Fatal(err)
	}
	// Reconnect to force a fresh snapshot after the rename.
	primary.Close()
	if source.watchers.Load() != 0 {
		t.Fatal("primary stopped with active watchers")
	}
	await(t, time.Second, "secondary stayed connected after primary closed", func() bool {
		return !secondary.Status().Connected
	})
	got, _ = load(t, destination)
	if got.Zones[0].Raw == "" {
		t.Fatal("secondary lost the zone while primary was down")
	}
	primaryConfig.ListenAddress = address
	primary = start(t, options, primaryConfig)
	if primary.CAPEM() != ca {
		t.Fatal("primary identity changed after restart")
	}
	await(t, 3*time.Second, "secondary did not report unreadable zone", func() bool {
		return strings.Contains(secondary.Status().LastError, `inline zone "example.test": read zone file`)
	})
	got, _ = load(t, destination)
	if got.Zones[0].Raw == "" {
		t.Fatal("secondary replaced the zone with empty data")
	}
	if err := os.Rename(zoneFile+".offline", zoneFile); err != nil {
		t.Fatal(err)
	}
	p.Site.Name = "after restart"
	waitRevision(apply(t, source, p), 3*time.Second)
	got, _ = load(t, destination)
	if got.Site.Name != p.Site.Name {
		t.Fatal("secondary did not resync after restart")
	}

	secondary.Close()
	await(t, time.Second, "secondary close left a primary stream or watcher alive", func() bool {
		return source.watchers.Load() == 0 && len(primary.Status().Peers) == 0
	})
}

func TestAuthentication(t *testing.T) {
	s, v := newStore(t, 1)
	cfg := model.HAConfig{Mode: model.HAPrimary, ListenAddress: reserveNonEphemeralAddr(t), Token: testToken}
	primary := start(t, Options{Store: s, Vault: v}, cfg)
	base := "https://" + primary.Addr().String()
	tlsConfig, err := clientTLS(model.HAConfig{CAPEM: primary.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: time.Second}
	request := func(path string) *http.Request {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	do := func(r *http.Request, want int) {
		t.Helper()
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || bytes.Contains(body, []byte(testToken)) {
			t.Fatalf("HTTP status %d, want %d, read error %v", resp.StatusCode, want, err)
		}
	}

	wrong := request(snapshotPath)
	newProtocol([]byte("wrong test token")).sign(wrong)
	do(wrong, http.StatusUnauthorized)

	right := newProtocol([]byte(testToken))
	stale := request(snapshotPath)
	right.sign(stale)
	stamp := "1"
	stale.Header.Set(timestampHeader, stamp)
	stale.Header.Set(signatureHeader, encoding.EncodeToString(right.mac(stale.Method, stale.URL.RequestURI(), stamp, stale.Header.Get(nonceHeader))))
	do(stale, http.StatusUnauthorized)

	changedQuery := request(snapshotPath + "?before=1")
	right.sign(changedQuery)
	changedQuery.URL.RawQuery = "after=1"
	do(changedQuery, http.StatusUnauthorized)

	replay := request(snapshotPath)
	right.sign(replay)
	do(replay, http.StatusOK)
	do(replay, http.StatusUnauthorized)
	primary.Close()
	transport.CloseIdleConnections()
	cfg.ListenAddress = strings.TrimPrefix(base, "https://")
	start(t, Options{Store: s, Vault: v}, cfg)
	do(replay, http.StatusUnauthorized)

	fresh := request(snapshotPath)
	right.sign(fresh)
	do(fresh, http.StatusOK)
}

type corruptResponse struct {
	http.ResponseWriter
}

func (w corruptResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w corruptResponse) Write(data []byte) (int, error) {
	data = slices.Clone(data)
	switch w.Header().Get("Content-Type") {
	case "application/octet-stream":
		data[len(data)-1] ^= 1
	case "text/event-stream":
		// Change the first base64 symbol without corrupting SSE framing.
		if data[6] == 'A' {
			data[6] = 'B'
		} else {
			data[6] = 'A'
		}
	}
	return w.ResponseWriter.Write(data)
}

func TestTamperedReplication(t *testing.T) {
	for _, path := range []string{snapshotPath, eventsPath} {
		t.Run(path, func(t *testing.T) {
			source, v1 := newStore(t, 1)
			destination, v2 := newStore(t, 2)
			sourceCfg, _ := load(t, source)
			sourceCfg.Site.Name = "unapplied"
			apply(t, source, sourceCfg)
			before, revision := load(t, destination)
			p := &primary{
				m: New(Options{Store: source, Vault: v1}),
				authenticator: authenticator{
					protocol: newProtocol([]byte(testToken)), store: source,
					nonces: make(map[string]int64), failures: make(map[string]int),
				},
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					w = corruptResponse{w}
				}
				p.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			secondary := start(t, Options{Store: destination, Vault: v2}, model.HAConfig{
				Mode: model.HASecondary, PrimaryURL: server.URL, CAPEM: string(ca), Token: testToken,
			})
			await(t, 2*time.Second, "secondary did not reject corrupted response", func() bool {
				return strings.Contains(secondary.Status().LastError, "could not authenticate")
			})
			got, gotRevision := load(t, destination)
			if gotRevision != revision || !reflect.DeepEqual(got, before) || secondary.Status().Connected {
				t.Fatal("tampered response changed secondary state")
			}
			secondary.Close()
			await(t, time.Second, "tampered response left a stream open", func() bool { return source.watchers.Load() == 0 })
		})
	}
}

func TestManagementEndpoint(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:444", "https://localhost:444", "https://127.0.0.1:0",
		"https://user@127.0.0.1:444", "https://127.0.0.1:444/?query",
	} {
		if _, err := primaryURL(raw); err == nil {
			t.Fatalf("accepted invalid primary URL %s", raw)
		}
	}
	standalone := start(t, Options{}, model.HAConfig{})
	if status := standalone.Status(); status.Mode != model.HAStandalone || status.Connected || standalone.Addr() != nil {
		t.Fatal("standalone enabled the management link")
	}
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)
	primary := start(t, Options{Store: source, Vault: v1}, model.HAConfig{
		Mode: model.HAPrimary, ListenAddress: "127.0.0.1:0", Token: testToken, ServerName: "ha.example.test",
	})
	config := model.HAConfig{
		Mode: model.HASecondary, PrimaryURL: "https://" + primary.Addr().String(),
		CAPEM: primary.CAPEM(), Token: testToken, ServerName: "wrong.example.test",
	}
	secondary := start(t, Options{Store: destination, Vault: v2}, config)
	await(t, 2*time.Second, "TLS did not reject a wrong server name", func() bool {
		return strings.Contains(secondary.Status().LastError, "certificate is valid for")
	})
	config.ServerName = "ha.example.test"
	if err := secondary.Configure(config); err != nil {
		t.Fatal(err)
	}
	await(t, 2*time.Second, "secondary did not verify the configured TLS name", func() bool {
		return secondary.Status().Connected
	})
	if err := secondary.Configure(model.HAConfig{Mode: model.HAStandalone}); err != nil {
		t.Fatal(err)
	}
	await(t, time.Second, "switching to standalone left the event stream open", func() bool {
		return source.watchers.Load() == 0
	})
}

func TestInlineZoneRejectsOutsideFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "outside.zone")
	if err := os.WriteFile(file, []byte("@ IN A 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(file, filepath.Join(dir, "escape.zone")); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large.zone")
	if err := os.WriteFile(large, bytes.Repeat([]byte("; padding\n"), (4<<20)/10+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, "escape.zone", "large.zone"} {
		if _, err := inlineZone(model.ZoneConfig{Name: "example.com", File: path}, dir); err == nil {
			t.Errorf("inlined unsafe zone file %q", path)
		}
	}
}

func TestConfigureRecoversAfterFailedStart(t *testing.T) {
	for _, sameAddress := range []bool{true, false} {
		name := "same address"
		if !sameAddress {
			name = "new address"
		}
		t.Run(name, func(t *testing.T) {
			busy := listenNonEphemeral(t)
			defer busy.Close()
			db, v := newStore(t, 1)
			m := New(Options{Store: db, Vault: v})
			t.Cleanup(func() { m.Close() })
			cfg := model.HAConfig{Mode: model.HAPrimary, ListenAddress: busy.Addr().String(), Token: testToken}
			if err := m.Configure(cfg); err != nil {
				t.Fatal(err)
			}
			if err := m.Start(); err == nil {
				t.Fatal("started HA on an occupied address")
			}
			if sameAddress {
				busy.Close()
			} else {
				cfg.ListenAddress = "127.0.0.1:0"
			}
			if err := m.Configure(cfg); err != nil {
				t.Fatal(err)
			}
			if m.Addr() == nil || m.Status().LastError != "" {
				t.Fatalf("HA did not start after Configure: %+v", m.Status())
			}
		})
	}
}

func TestStatusExchangeAndPeerReachability(t *testing.T) {
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)

	pCfg, _ := load(t, source)
	pCfg.Site.Name = "pair-site"
	primaryRev := apply(t, source, pCfg)

	var secReportedRev atomic.Int64
	primary := start(t, Options{
		Store:          source,
		Vault:          v1,
		StatusInterval: 30 * time.Millisecond,
		PeerTimeout:    250 * time.Millisecond,
		Summary: func() model.NodeSummary {
			_, rev, _ := source.Load(t.Context())
			return model.NodeSummary{
				Node:             "dns-primary",
				Role:             model.HAPrimary,
				Version:          "1.0.0",
				Revision:         rev,
				EgressHealthy:    true,
				ActiveTunnels:    []string{"wg-primary"},
				AdmittedRoutes:   4,
				LookupsPerMinute: 12.5,
				CacheHitShare:    0.75,
				BlockingEnabled:  true,
				ListenersRunning: 2,
				ListenersTotal:   2,
			}
		},
	}, model.HAConfig{Mode: model.HAPrimary, NodeName: "dns-primary", ListenAddress: "127.0.0.1:0", Token: testToken})

	if primary.Status().Connected {
		t.Fatal("primary connected before any peer exchanged status")
	}
	if primary.PairPeer() != nil {
		t.Fatal("primary peer should be nil before first exchange")
	}

	var secondaryRef atomic.Pointer[Manager]
	secondary := start(t, Options{
		Store:          destination,
		Vault:          v2,
		StatusInterval: 30 * time.Millisecond,
		PeerTimeout:    250 * time.Millisecond,
		Summary: func() model.NodeSummary {
			_, rev, _ := destination.Load(t.Context())
			priRev := secReportedRev.Load()
			if priRev == 0 {
				if sec := secondaryRef.Load(); sec != nil {
					priRev = sec.Status().PrimaryRevision
				}
			}
			return model.NodeSummary{
				Node:             "dns-secondary",
				Role:             model.HASecondary,
				Version:          "1.0.0",
				Revision:         rev,
				PrimaryRevision:  priRev,
				EgressHealthy:    true,
				ActiveTunnels:    []string{"wg-secondary"},
				AdmittedRoutes:   3,
				LookupsPerMinute: 8.0,
				CacheHitShare:    0.5,
				BlockingEnabled:  true,
				ListenersRunning: 1,
				ListenersTotal:   1,
			}
		},
	}, model.HAConfig{
		Mode:       model.HASecondary,
		NodeName:   "dns-secondary",
		PrimaryURL: "https://" + primary.Addr().String(),
		CAPEM:      primary.CAPEM(),
		Token:      testToken,
	})
	secondaryRef.Store(secondary)

	await(t, 2*time.Second, "status exchange on both nodes", func() bool {
		pp := primary.PairPeer()
		sp := secondary.PairPeer()
		return pp != nil && pp.Reachable && pp.Node == "dns-secondary" && pp.Summary.PrimaryRevision == primaryRev &&
			sp != nil && sp.Reachable && sp.Node == "dns-primary" && sp.Summary.Revision == primaryRev &&
			primary.Status().Connected && len(primary.Status().Peers) == 1 &&
			primary.Status().Peers[0].Revision == primaryRev
	})

	// HAPeer.Revision reflects what the secondary reports, not what the primary sends.
	secReportedRev.Store(primaryRev - 1)
	pCfg, _ = load(t, source)
	pCfg.Site.Name = "pair-site-2"
	newPrimaryRev := apply(t, source, pCfg)
	await(t, 2*time.Second, "primary HAPeer reflects secondary reported revision", func() bool {
		st := primary.Status()
		return len(st.Peers) == 1 && st.Peers[0].Revision == primaryRev-1
	})
	if primary.Status().Peers[0].Revision == newPrimaryRev {
		t.Fatal("HAPeer.Revision copied primary revision instead of secondary reported revision")
	}

	// Stopping secondary causes reachable and primary.Connected to become false after PeerTimeout,
	// while keeping the last summary and last_seen.
	secondary.Close()
	await(t, 2*time.Second, "primary peer becomes unreachable after timeout", func() bool {
		pp := primary.PairPeer()
		return pp != nil && !pp.Reachable && pp.Node == "dns-secondary" && !pp.LastSeen.IsZero() && !primary.Status().Connected
	})
}

func TestPeerCallsInFlightLimitAndAuth(t *testing.T) {
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)

	blockPri := make(chan struct{})
	enteredPri := make(chan struct{}, maxInFlightCalls+2)
	blockSec := make(chan struct{})
	enteredSec := make(chan struct{}, maxInFlightCalls+2)

	primary := start(t, Options{
		Store:          source,
		Vault:          v1,
		StatusInterval: 50 * time.Millisecond,
		CallDeadline:   5 * time.Second,
		HandleCall: func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
			if req.Path == "/block" {
				enteredPri <- struct{}{}
				select {
				case <-blockPri:
				case <-ctx.Done():
					return model.PeerResponse{}, ctx.Err()
				}
			}
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: []byte(`{"from":"primary"}`)}, nil
		},
	}, model.HAConfig{Mode: model.HAPrimary, ListenAddress: "127.0.0.1:0", Token: testToken})

	secondary := start(t, Options{
		Store:          destination,
		Vault:          v2,
		StatusInterval: 50 * time.Millisecond,
		CallDeadline:   5 * time.Second,
		HandleCall: func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
			if req.Path == "/block" {
				enteredSec <- struct{}{}
				select {
				case <-blockSec:
				case <-ctx.Done():
					return model.PeerResponse{}, ctx.Err()
				}
			}
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: []byte(`{"from":"secondary"}`)}, nil
		},
	}, model.HAConfig{
		Mode:       model.HASecondary,
		PrimaryURL: "https://" + primary.Addr().String(),
		CAPEM:      primary.CAPEM(),
		Token:      testToken,
	})

	await(t, 2*time.Second, "pair connected", func() bool {
		return secondary.Status().Connected && primary.Status().Connected
	})

	// Secondary -> Primary: 8 in flight succeed, 9th returns ErrPeerBusy.
	errsPri := make(chan error, maxInFlightCalls)
	for range maxInFlightCalls {
		go func() {
			resp, err := secondary.CallPeer(t.Context(), model.PeerRequest{Method: http.MethodGet, Path: "/block"})
			if err == nil && resp.Status != http.StatusOK {
				err = errors.New("unexpected status")
			}
			errsPri <- err
		}()
	}
	for range maxInFlightCalls {
		select {
		case <-enteredPri:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 8 secondary->primary calls to enter")
		}
	}
	if _, err := secondary.CallPeer(t.Context(), model.PeerRequest{Method: http.MethodGet, Path: "/status"}); !errors.Is(err, model.ErrPeerBusy) {
		t.Fatalf("9th secondary->primary call err = %v, want ErrPeerBusy", err)
	}
	close(blockPri)
	for range maxInFlightCalls {
		if err := <-errsPri; err != nil {
			t.Fatalf("blocked secondary->primary call failed: %v", err)
		}
	}

	// Primary -> Secondary: 8 in flight succeed, 9th returns ErrPeerBusy.
	errsSec := make(chan error, maxInFlightCalls)
	for range maxInFlightCalls {
		go func() {
			resp, err := primary.CallPeer(t.Context(), model.PeerRequest{Method: http.MethodGet, Path: "/block"})
			if err == nil && resp.Status != http.StatusOK {
				err = errors.New("unexpected status")
			}
			errsSec <- err
		}()
	}
	for range maxInFlightCalls {
		select {
		case <-enteredSec:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 8 primary->secondary calls to enter")
		}
	}
	if _, err := primary.CallPeer(t.Context(), model.PeerRequest{Method: http.MethodGet, Path: "/status"}); !errors.Is(err, model.ErrPeerBusy) {
		t.Fatalf("9th primary->secondary call err = %v, want ErrPeerBusy", err)
	}
	close(blockSec)
	for range maxInFlightCalls {
		if err := <-errsSec; err != nil {
			t.Fatalf("blocked primary->secondary call failed: %v", err)
		}
	}

	// Verify /api/v1/ha/call rejects unsigned and replayed requests.
	tlsCfg, err := clientTLS(model.HAConfig{CAPEM: primary.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	t.Cleanup(tr.CloseIdleConnections)
	hc := &http.Client{Transport: tr, Timeout: time.Second}
	base := "https://" + primary.Addr().String()

	unsigned, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+callPath, bytes.NewReader([]byte("nope")))
	resp, err := hc.Do(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned /ha/call status = %d, want 401", resp.StatusCode)
	}

	// Replay check on /ha/call.
	proto := newProtocol([]byte(testToken))
	signed1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+callPath, nil)
	proto.sealRequest(signed1, callPath, []byte(`{"method":"GET","path":"/status"}`))
	sealedBody, _ := io.ReadAll(signed1.Body)
	signed1.Body = io.NopCloser(bytes.NewReader(sealedBody))
	resp1, err := hc.Do(signed1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("signed /ha/call status = %d, want 200", resp1.StatusCode)
	}
	signed2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+callPath, bytes.NewReader(sealedBody))
	signed2.Header = signed1.Header.Clone()
	resp2, err := hc.Do(signed2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed /ha/call status = %d, want 401", resp2.StatusCode)
	}
}

func TestAuthReplication(t *testing.T) {
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)

	secHash, err := bcrypt.GenerateFromPassword([]byte("sec-local-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	priHash, err := bcrypt.GenerateFromPassword([]byte("pri-shared-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}

	// Reserve a closed non-ephemeral port so the Secondary starts never-synced.
	haAddr := reserveNonEphemeralAddr(t)

	// Prepare primary store with its own account, but don't start primary yet.
	pCfg, _ := load(t, source)
	pCfg.HA = model.HAConfig{Mode: model.HAPrimary, ListenAddress: haAddr, Token: testToken}
	pCfg.Auth.Users = []model.UserConfig{{Username: "pri-admin", PasswordHash: model.Secret(priHash)}}
	priRev := apply(t, source, pCfg)

	// Start primary briefly only to generate its CA, then stop before secondary starts?
	// Even better: start secondary pointing at haAddr without primary running (never synced).
	sCfg, _ := load(t, destination)
	sCfg.Auth.Users = []model.UserConfig{{Username: "sec-local", PasswordHash: model.Secret(secHash)}}
	apply(t, destination, sCfg)
	if err := destination.KVPut(t.Context(), "api_tokens", "sec-token", []byte(`{"id":"1"}`)); err != nil {
		t.Fatal(err)
	}

	// Start primary to obtain its CA, then close it so we can test never-synced secondary.
	primary := start(t, Options{Store: source, Vault: v1}, pCfg.HA)
	ca := primary.CAPEM()
	primary.Close()

	secondary := start(t, Options{Store: destination, Vault: v2}, model.HAConfig{
		Mode:       model.HASecondary,
		PrimaryURL: "https://" + haAddr,
		CAPEM:      ca,
		Token:      testToken,
	})
	// Wait briefly to confirm secondary stays unsynced and keeps its own local account.
	await(t, 2*time.Second, "secondary records connection failure", func() bool {
		return secondary.Status().LastError != ""
	})
	gotUnsynced, _ := load(t, destination)
	if len(gotUnsynced.Auth.Users) != 1 || gotUnsynced.Auth.Users[0].Username != "sec-local" {
		t.Fatalf("never-synced secondary lost local accounts: %+v", gotUnsynced.Auth.Users)
	}

	// Now start primary -> first sync replaces secondary's accounts with primary's.
	primary = start(t, Options{Store: source, Vault: v1}, pCfg.HA)
	await(t, 3*time.Second, "secondary syncs accounts from primary", func() bool {
		st := secondary.Status()
		return st.Connected && st.PrimaryRevision == priRev
	})
	gotSynced, _ := load(t, destination)
	if len(gotSynced.Auth.Users) != 1 || gotSynced.Auth.Users[0].Username != "pri-admin" {
		t.Fatalf("secondary did not receive primary accounts: %+v", gotSynced.Auth.Users)
	}
	priLoaded, _ := load(t, source)
	if gotSynced.Auth.Users[0].PasswordHash == priLoaded.Auth.Users[0].PasswordHash {
		t.Fatal("secondary received primary vault envelope instead of sealing with its own vault")
	}
	assertSecret(t, v2, gotSynced.Auth.Users[0].PasswordHash, model.AADPasswordHash, model.Secret(priHash))

	// Local API tokens in KV stay per-Node.
	tokVal, err := destination.KVGet(t.Context(), "api_tokens", "sec-token")
	if err != nil || string(tokVal) != `{"id":"1"}` {
		t.Fatalf("secondary local KV token changed: %q, %v", tokVal, err)
	}
}

func TestManagerConfigureNoDeadlockWithStatusLoop(t *testing.T) {
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)

	primary := start(t, Options{Store: source, Vault: v1}, model.HAConfig{
		Mode: model.HAPrimary, ListenAddress: "127.0.0.1:0", Token: testToken,
	})
	secHA := model.HAConfig{
		Mode:       model.HASecondary,
		PrimaryURL: "https://" + primary.Addr().String(),
		CAPEM:      primary.CAPEM(),
		Token:      testToken,
	}

	// Case 1: default localSummary (opts.Summary == nil) previously acquired m.mu
	// while Configure held m.mu waiting for the worker to exit.
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var secondary *Manager
	secondary = start(t, Options{
		Store:          destination,
		Vault:          v2,
		StatusInterval: 2 * time.Millisecond,
		Summary: func() model.NodeSummary {
			select {
			case entered <- struct{}{}:
				<-release
			default:
			}
			_ = secondary.CAPEM()
			_ = secondary.Addr()
			return model.NodeSummary{Node: "sec", Role: model.HASecondary}
		},
	}, secHA)

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("status loop never invoked Summary")
	}

	reconfDone := make(chan error, 1)
	go func() {
		reconfDone <- secondary.Configure(model.HAConfig{Mode: model.HAStandalone})
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)

	select {
	case err := <-reconfDone:
		if err != nil {
			t.Fatalf("Configure failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock in Manager.Configure while Summary called CAPEM/Addr")
	}
}

func TestSyncedConfigConsistentUnderReplication(t *testing.T) {
	source, v1 := newStore(t, 1)
	destination, v2 := newStore(t, 2)

	pCfg, _ := load(t, source)
	pCfg.Site.Name = "rev-0"
	initRev := apply(t, source, pCfg)

	primary := start(t, Options{Store: source, Vault: v1}, model.HAConfig{
		Mode: model.HAPrimary, ListenAddress: "127.0.0.1:0", Token: testToken,
	})
	secondary := start(t, Options{Store: destination, Vault: v2}, model.HAConfig{
		Mode:       model.HASecondary,
		PrimaryURL: "https://" + primary.Addr().String(),
		CAPEM:      primary.CAPEM(),
		Token:      testToken,
	})
	await(t, 3*time.Second, "initial sync", func() bool {
		return secondary.Status().PrimaryRevision >= initRev
	})

	// Record exact mapping of Primary revision -> site name before applying each rev.
	revNames := map[int64]string{initRev: "rev-0"}
	var mapMu atomic.Pointer[map[int64]string]
	snapshotMap := func() {
		cp := make(map[int64]string, len(revNames))
		for k, v := range revNames {
			cp[k] = v
		}
		mapMu.Store(&cp)
	}
	snapshotMap()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			cfg, _, priRev, err := secondary.SyncedConfig(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				errCh <- err
				return
			}
			m := *mapMu.Load()
			if want, ok := m[priRev]; ok && cfg.Site.Name != want {
				errCh <- errors.New("torn SyncedConfig: site.name=" + cfg.Site.Name + " want=" + want)
				return
			}
		}
	}()

	lastRev := initRev
	for i := 1; i <= 25; i++ {
		cur, curRev := load(t, source)
		name := "rev-" + strings.Repeat("x", i)
		cur.Site.Name = name
		revNames[curRev+1] = name
		snapshotMap()
		lastRev = apply(t, source, cur)
		time.Sleep(10 * time.Millisecond)
	}
	await(t, 5*time.Second, "final sync", func() bool {
		return secondary.Status().PrimaryRevision >= lastRev
	})
	cancel()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}
