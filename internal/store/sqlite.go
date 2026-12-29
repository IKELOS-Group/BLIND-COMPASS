// Package store persists the ordered declarative config and local KV state.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

type Store struct {
	db       *sql.DB
	vault    model.SecretVault
	zonesDir string

	poolSizeWarn sync.Once

	// Serialize local commits and notifications so watchers see revisions in order.
	applyMu  sync.Mutex
	watchMu  sync.Mutex
	watchers map[chan int64]struct{}
	closed   bool

	authWriteMu  sync.Mutex
	scimMu       sync.Mutex
	scim         atomic.Pointer[scimDirectory]
	scimLocal    atomic.Pointer[map[revocationTarget]model.OIDCRevocation]
	scimWatchers map[chan int64]struct{}
}

var _ model.ConfigStore = (*Store)(nil)

var migrations = []string{
	`CREATE TABLE settings (key TEXT PRIMARY KEY, value BLOB NOT NULL);
	CREATE TABLE config_revision (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), revision INTEGER NOT NULL);
	INSERT INTO config_revision VALUES (1, 1);
	CREATE TABLE listeners (position INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, data BLOB NOT NULL);
	CREATE TABLE views (position INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, data BLOB NOT NULL);
	CREATE TABLE zones (position INTEGER PRIMARY KEY, name TEXT NOT NULL, data BLOB NOT NULL);
	CREATE TABLE records (
		zone INTEGER NOT NULL REFERENCES zones(position) ON DELETE CASCADE,
		position INTEGER NOT NULL, name TEXT NOT NULL, rrtype TEXT NOT NULL, ttl INTEGER NOT NULL,
		value TEXT NOT NULL, views BLOB NOT NULL, PRIMARY KEY (zone, position)
	);
	CREATE TABLE blocklists (position INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, data BLOB NOT NULL);
	CREATE TABLE rules (position INTEGER PRIMARY KEY, rule TEXT NOT NULL, views BLOB NOT NULL, comment TEXT NOT NULL);
	CREATE TABLE vpn_profiles (position INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, data BLOB NOT NULL);
	CREATE TABLE upstream_stamps (
		kind TEXT NOT NULL CHECK (kind IN ('relay', 'resolver')), position INTEGER NOT NULL,
		name TEXT NOT NULL, stamp TEXT NOT NULL, operator TEXT NOT NULL, jurisdiction TEXT NOT NULL, asn INTEGER NOT NULL,
		PRIMARY KEY (kind, position), UNIQUE (kind, name)
	);
	CREATE TABLE users (position INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL);
	CREATE TABLE kv (bucket TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (bucket, key));`,
	`INSERT INTO settings VALUES ('protections', '{}');`,
	`INSERT OR IGNORE INTO settings VALUES ('archive', '{}');`,
	`INSERT OR IGNORE INTO settings VALUES ('assistant', '{}');`,
}

func Open(path string, vault model.SecretVault) (*Store, error) {
	if vault == nil {
		return nil, errors.New("store requires a secret vault")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := privateDBFile(path); err != nil {
		return nil, fmt.Errorf("prepare database file: %w", err)
	}

	dsn := url.URL{Scheme: "file", Path: path}
	params := url.Values{
		"mode": {"rw"}, "_txlock": {"immediate"},
		"_pragma": {"busy_timeout(5000)", "foreign_keys(ON)"},
	}
	dsn.RawQuery = params.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, vault: vault, zonesDir: filepath.Join(filepath.Dir(path), "zones"), watchers: make(map[chan int64]struct{}), scimWatchers: make(map[chan int64]struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.initialize(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	return s, nil
}

func privateDBFile(path string) error {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("database must be a regular file")
	}
	return f.Chmod(0600)
}

func (s *Store) initialize(ctx context.Context) error {
	var journal string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil {
		return err
	}
	if journal != "wal" {
		return errors.New("could not enable WAL")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > len(migrations) {
		return fmt.Errorf("unsupported database schema version %d", version)
	}
	for i := version; i < len(migrations); i++ {
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", i+1)); err != nil {
			return err
		}
	}
	if version == 0 {
		if err := writeConfig(ctx, tx, normalize(DefaultConfig())); err != nil {
			return err
		}
	} else if err := refreshCatalogSnapshots(ctx, tx); err != nil {
		return fmt.Errorf("refresh Catalog subscriptions: %w", err)
	}
	snap, err := loadSCIM(ctx, tx)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.scim.Store(newSCIMDirectory(snap))
	s.scimLocal.Store(&map[revocationTarget]model.OIDCRevocation{})
	return nil
}

// refreshCatalogSnapshots brings stored Catalog subscriptions up to date with
// this binary's Catalog, as a new revision when anything changed.
func refreshCatalogSnapshots(ctx context.Context, tx *sql.Tx) error {
	var lists []model.BlocklistConfig
	if err := readItems(ctx, tx, "blocklists", &lists); err != nil {
		return err
	}
	next := slices.Clone(lists)
	snapshotCatalog(next)
	if reflect.DeepEqual(lists, next) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM blocklists"); err != nil {
		return err
	}
	if err := writeItems(ctx, tx, "blocklists", next, func(v model.BlocklistConfig) string { return v.Name }); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE config_revision SET revision=revision+1 WHERE singleton=1")
	return err
}

func (s *Store) Close() error {
	s.watchMu.Lock()
	s.closed = true
	for _, watchers := range []map[chan int64]struct{}{s.watchers, s.scimWatchers} {
		for ch := range watchers {
			close(ch)
			delete(watchers, ch)
		}
	}
	s.watchMu.Unlock()
	return s.db.Close()
}

// LockAuthWrite serializes admission checks with online auth writes and directory clears.
func (s *Store) LockAuthWrite() func() {
	s.authWriteMu.Lock()
	return s.authWriteMu.Unlock
}

func (s *Store) Load(ctx context.Context) (*model.Config, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin config load: %w", err)
	}
	defer tx.Rollback()
	cfg, rev, err := readConfig(ctx, tx)
	if err != nil {
		return nil, 0, fmt.Errorf("load config: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("finish config load: %w", err)
	}
	if cfg.Upstream.PoolSize == 1 {
		cfg.Upstream.PoolSize = 2
		s.poolSizeWarn.Do(func() {
			slog.Warn("Raised stored upstream.pool_size from 1 to 2 to allow two operator-disjoint routes")
		})
	}
	return cfg, rev, nil
}

func (s *Store) Watch() (<-chan int64, func()) {
	return s.watch(s.watchers)
}

func (s *Store) watch(watchers map[chan int64]struct{}) (<-chan int64, func()) {
	ch := make(chan int64, 1)
	s.watchMu.Lock()
	if s.closed {
		close(ch)
	} else {
		watchers[ch] = struct{}{}
	}
	s.watchMu.Unlock()
	return ch, func() {
		s.watchMu.Lock()
		defer s.watchMu.Unlock()
		if _, ok := watchers[ch]; ok {
			delete(watchers, ch)
			close(ch)
		}
	}
}

func (s *Store) notify(rev int64) {
	s.notifyWatchers(s.watchers, rev)
}

func (s *Store) notifyWatchers(watchers map[chan int64]struct{}, rev int64) {
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	for ch := range watchers {
		select {
		case <-ch:
		default:
		}
		ch <- rev
	}
}

func (s *Store) KVGet(ctx context.Context, bucket, key string) ([]byte, error) {
	var value []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM kv WHERE bucket=? AND key=?", bucket, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return value, err
}

func (s *Store) KVPut(ctx context.Context, bucket, key string, value []byte) error {
	if value == nil {
		value = []byte{}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO kv VALUES (?, ?, ?)
		ON CONFLICT(bucket, key) DO UPDATE SET value=excluded.value`, bucket, key, value)
	return err
}

func (s *Store) KVDelete(ctx context.Context, bucket, key string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM kv WHERE bucket=? AND key=?", bucket, key)
	return err
}

func (s *Store) KVList(ctx context.Context, bucket string) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT key, value FROM kv WHERE bucket=?", bucket)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]byte)
	for rows.Next() {
		var key string
		var value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

type setting struct {
	key    string
	target any
}

func settings(c *model.Config) []setting {
	return []setting{
		{"version", &c.Version}, {"site", &c.Site}, {"blocking", &c.Blocking}, {"protections", &c.Protections},
		{"reverse_resolvers", &c.ReverseResolvers},
		{"vpn", &c.VPN}, {"upstream", &c.Upstream}, {"cache", &c.Cache}, {"dnssec", &c.DNSSEC},
		{"archive", &c.Archive},
		{"assistant", &c.Assistant}, {"auth", &c.Auth},
		{"telemetry", &c.Telemetry}, {"tls", &c.TLS}, {"ha", &c.HA},
	}
}

func singletonConfig(c *model.Config) model.Config {
	out := *c
	out.VPN.Profiles = nil
	out.Upstream.Relays = nil
	out.Upstream.Resolvers = nil
	out.Auth.Users = nil
	out.Auth.Presence = model.AuthPresence{}
	return out
}

// These tables store one typed config item per row. Attributes that are
// themselves lists stay inside their row; records are independent zone children.
func writeItems[T any](ctx context.Context, tx *sql.Tx, table string, items []T, name func(T) string) error {
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO "+table+" (position, name, data) VALUES (?, ?, ?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i, item := range items {
		data, err := json.Marshal(item)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, i, name(item), data); err != nil {
			return fmt.Errorf("write %s[%d]: %w", table, i, err)
		}
	}
	return nil
}

func readItems[T any](ctx context.Context, tx *sql.Tx, table string, dst *[]T) error {
	return scanRows(ctx, tx, "SELECT data FROM "+table+" ORDER BY position", func(rows *sql.Rows) error {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return err
		}
		var item T
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		*dst = append(*dst, item)
		return nil
	})
}

func scanRows(ctx context.Context, tx *sql.Tx, query string, row func(*sql.Rows) error, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func writeConfig(ctx context.Context, tx *sql.Tx, c *model.Config) error {
	// Delete zones first to cascade their records.
	for _, table := range []string{"listeners", "views", "zones", "blocklists", "rules", "vpn_profiles", "upstream_stamps", "users"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table); err != nil {
			return err
		}
	}
	singletons := singletonConfig(c)
	for _, item := range settings(&singletons) {
		target := item.target
		if item.key == "auth" {
			target = struct {
				LocalDisabled bool                `json:"local_disabled"`
				Realms        []model.RealmConfig `json:"realms"`
			}{singletons.Auth.LocalDisabled, singletons.Auth.Realms}
		}
		data, err := json.Marshal(target)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO settings VALUES (?, ?)", item.key, data); err != nil {
			return err
		}
	}
	zones := make([]model.ZoneConfig, 0, len(c.Zones))
	for _, z := range c.Zones {
		z.Records = nil
		zones = append(zones, z)
	}
	if err := writeItems(ctx, tx, "listeners", c.Listeners, func(v model.ListenerConfig) string { return v.Name }); err != nil {
		return err
	}
	if err := writeItems(ctx, tx, "views", c.Views, func(v model.ViewConfig) string { return v.Name }); err != nil {
		return err
	}
	if err := writeItems(ctx, tx, "zones", zones, func(v model.ZoneConfig) string { return v.Name }); err != nil {
		return err
	}
	if err := writeItems(ctx, tx, "blocklists", c.Blocklists, func(v model.BlocklistConfig) string { return v.Name }); err != nil {
		return err
	}
	if err := writeItems(ctx, tx, "vpn_profiles", c.VPN.Profiles, func(v model.WireGuardProfile) string { return v.Name }); err != nil {
		return err
	}
	for i, z := range c.Zones {
		for j, r := range z.Records {
			views, err := json.Marshal(r.Views)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO records VALUES (?, ?, ?, ?, ?, ?, ?)", i, j, r.Name, r.Type, r.TTL, r.Value, views); err != nil {
				return err
			}
		}
	}
	for i, r := range c.Rules {
		views, err := json.Marshal(r.Views)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO rules VALUES (?, ?, ?, ?)", i, r.Rule, views, r.Comment); err != nil {
			return err
		}
	}
	for _, group := range []struct {
		kind   string
		stamps []model.HopStamp
	}{{"relay", c.Upstream.Relays}, {"resolver", c.Upstream.Resolvers}} {
		for i, stamp := range group.stamps {
			if _, err := tx.ExecContext(ctx, "INSERT INTO upstream_stamps VALUES (?, ?, ?, ?, ?, ?, ?)", group.kind, i, stamp.Name, stamp.Stamp, stamp.Operator, stamp.Jurisdiction, stamp.ASN); err != nil {
				return err
			}
		}
	}
	for i, u := range c.Auth.Users {
		if _, err := tx.ExecContext(ctx, "INSERT INTO users VALUES (?, ?, ?)", i, u.Username, string(u.PasswordHash)); err != nil {
			return err
		}
	}
	return nil
}

func readConfig(ctx context.Context, tx *sql.Tx) (*model.Config, int64, error) {
	var rev int64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM config_revision WHERE singleton=1").Scan(&rev); err != nil {
		return nil, 0, err
	}
	c := &model.Config{
		Archive:   defaultArchive,
		Assistant: defaultAssistant,
		DNSSEC:    defaultDNSSEC(),
		Listeners: []model.ListenerConfig{}, Views: []model.ViewConfig{},
		Zones: []model.ZoneConfig{}, Blocklists: []model.BlocklistConfig{}, Rules: []model.RuleConfig{},
	}
	for _, item := range settings(c) {
		var data []byte
		if err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", item.key).Scan(&data); err != nil {
			if (item.key == "reverse_resolvers" || item.key == "auth" || item.key == "dnssec") && errors.Is(err, sql.ErrNoRows) {
				continue // Older databases omit these settings.
			}
			return nil, 0, fmt.Errorf("read %s setting: %w", item.key, err)
		}
		if err := json.Unmarshal(data, item.target); err != nil {
			return nil, 0, fmt.Errorf("decode %s setting: %w", item.key, err)
		}
	}
	defaultLaterSettings(&c.Upstream)
	if err := readItems(ctx, tx, "listeners", &c.Listeners); err != nil {
		return nil, 0, err
	}
	if err := readItems(ctx, tx, "views", &c.Views); err != nil {
		return nil, 0, err
	}
	if err := readItems(ctx, tx, "zones", &c.Zones); err != nil {
		return nil, 0, err
	}
	if err := readItems(ctx, tx, "blocklists", &c.Blocklists); err != nil {
		return nil, 0, err
	}
	if err := readItems(ctx, tx, "vpn_profiles", &c.VPN.Profiles); err != nil {
		return nil, 0, err
	}

	err := scanRows(ctx, tx, "SELECT zone, name, rrtype, ttl, value, views FROM records ORDER BY zone, position", func(rows *sql.Rows) error {
		var zone int
		var r model.RecordConfig
		var views []byte
		if err := rows.Scan(&zone, &r.Name, &r.Type, &r.TTL, &r.Value, &views); err != nil {
			return err
		}
		if zone < 0 || zone >= len(c.Zones) {
			return errors.New("invalid database zone position")
		}
		if err := json.Unmarshal(views, &r.Views); err != nil {
			return err
		}
		c.Zones[zone].Records = append(c.Zones[zone].Records, r)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	err = scanRows(ctx, tx, "SELECT rule, views, comment FROM rules ORDER BY position", func(rows *sql.Rows) error {
		var r model.RuleConfig
		var views []byte
		if err := rows.Scan(&r.Rule, &views, &r.Comment); err != nil {
			return err
		}
		if err := json.Unmarshal(views, &r.Views); err != nil {
			return err
		}
		c.Rules = append(c.Rules, r)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	for _, group := range []struct {
		kind   string
		stamps *[]model.HopStamp
	}{{"relay", &c.Upstream.Relays}, {"resolver", &c.Upstream.Resolvers}} {
		err = scanRows(ctx, tx, "SELECT name, stamp, operator, jurisdiction, asn FROM upstream_stamps WHERE kind=? ORDER BY position", func(rows *sql.Rows) error {
			var h model.HopStamp
			if err := rows.Scan(&h.Name, &h.Stamp, &h.Operator, &h.Jurisdiction, &h.ASN); err != nil {
				return err
			}
			*group.stamps = append(*group.stamps, h)
			return nil
		}, group.kind)
		if err != nil {
			return nil, 0, err
		}
	}
	c.Auth.Users = nil
	err = scanRows(ctx, tx, "SELECT username, password_hash FROM users ORDER BY position", func(rows *sql.Rows) error {
		var u model.UserConfig
		var hash string
		if err := rows.Scan(&u.Username, &hash); err != nil {
			return err
		}
		u.PasswordHash = model.Secret(hash)
		c.Auth.Users = append(c.Auth.Users, u)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	err = c.EachSecret(func(path, _ string, value model.Secret) (model.Secret, error) {
		if value != "" && !value.IsSealed() {
			return "", fmt.Errorf("%s: invalid stored secret", path)
		}
		return value, nil
	})
	if err != nil {
		return nil, 0, err
	}
	return c, rev, nil
}
