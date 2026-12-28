package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
)

const backupTimestamp = "20060102T150405Z"

var backupFilename = regexp.MustCompile(`^blind-compass-(manual|scheduled|pre-upgrade)-([0-9]{8}T[0-9]{6}Z)(-[0-9a-f]+)?\.bcbak$`)

type Options struct {
	DataDir    string
	Store      model.ConfigStore
	Vault      model.SecretVault
	AppVersion string
	Logger     *slog.Logger
	Now        func() time.Time
}

type Manager struct {
	opts Options
	mu   sync.Mutex
	wake chan struct{}

	lifecycle sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
}

type schedule struct {
	Enabled        bool         `json:"enabled"`
	Interval       string       `json:"interval"`
	RetentionCount int          `json:"retention_count"`
	SealedPassword model.Secret `json:"sealed_password,omitempty"`
	LastRunAt      time.Time    `json:"last_run_at,omitzero"`
	LastFile       string       `json:"last_file,omitempty"`
	LastError      string       `json:"last_error,omitempty"`
	NextRunAt      time.Time    `json:"next_run_at,omitzero"`
}

func (s schedule) status() model.BackupScheduleStatus {
	return model.BackupScheduleStatus{
		Enabled: s.Enabled, Interval: s.Interval, RetentionCount: s.RetentionCount,
		HasPassword: s.SealedPassword.IsSealed(), LastRunAt: s.LastRunAt,
		LastFile: s.LastFile, LastError: s.LastError, NextRunAt: s.NextRunAt,
	}
}

func NewManager(opts Options) (*Manager, error) {
	if opts.Store == nil || opts.Vault == nil {
		return nil, errors.New("backup manager requires a store and vault")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	dir, err := openDir(opts.DataDir, "backups", true)
	if err != nil {
		return nil, fmt.Errorf("open backups directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Chmod(0700); err != nil {
		return nil, fmt.Errorf("secure backups directory: %w", err)
	}
	return &Manager{opts: opts, wake: make(chan struct{}, 1)}, nil
}

func scheduleInterval(interval string) (time.Duration, error) {
	d, err := time.ParseDuration(interval)
	if err != nil || d < time.Hour || d > 720*time.Hour {
		return 0, errors.New("backup interval must be a duration between 1h and 720h")
	}
	return d, nil
}

func (m *Manager) loadSchedule(ctx context.Context) (schedule, error) {
	s := schedule{Interval: "24h", RetentionCount: 7}
	data, err := m.opts.Store.KVGet(ctx, model.KVBackupsBucket, model.KVBackupScheduleKey)
	if err != nil || len(data) == 0 {
		return s, err
	}
	defer clear(data)
	if err := json.Unmarshal(data, &s); err != nil {
		return s, errors.New("invalid stored backup schedule")
	}
	if _, err := scheduleInterval(s.Interval); err != nil {
		return s, err
	}
	if s.RetentionCount < 1 || s.RetentionCount > 100 ||
		(s.SealedPassword != "" && !s.SealedPassword.IsSealed()) {
		return s, errors.New("invalid stored backup schedule")
	}
	return s, nil
}

func (m *Manager) saveSchedule(ctx context.Context, s schedule) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return m.opts.Store.KVPut(ctx, model.KVBackupsBucket, model.KVBackupScheduleKey, data)
}

func (m *Manager) Overview(ctx context.Context) (model.BackupsOverview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.loadSchedule(ctx)
	if err != nil {
		return model.BackupsOverview{}, err
	}
	files, err := m.files()
	return model.BackupsOverview{Schedule: s.status(), Files: files}, err
}

func (m *Manager) UpdateSchedule(ctx context.Context, req model.BackupScheduleUpdate) (model.BackupScheduleStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.loadSchedule(ctx)
	if err != nil {
		return model.BackupScheduleStatus{}, err
	}
	if req.Interval == "" {
		req.Interval = s.Interval
	}
	d, err := scheduleInterval(req.Interval)
	if err != nil {
		return model.BackupScheduleStatus{}, err
	}
	if req.RetentionCount == 0 {
		req.RetentionCount = s.RetentionCount
	}
	if req.RetentionCount < 1 || req.RetentionCount > 100 {
		return model.BackupScheduleStatus{}, errors.New("backup retention count must be between 1 and 100")
	}
	if req.Password != "" {
		pw := []byte(req.Password)
		defer clear(pw)
		if err := validatePassword(pw); err != nil {
			return model.BackupScheduleStatus{}, err
		}
		sealed, err := m.opts.Vault.Seal(pw, model.AADBackupSchedulePassword)
		if err != nil || !sealed.IsSealed() {
			return model.BackupScheduleStatus{}, errors.New("cannot seal backup schedule password")
		}
		s.SealedPassword = sealed
	}
	if req.Enabled {
		if !s.SealedPassword.IsSealed() {
			return model.BackupScheduleStatus{}, errors.New("a backup password is required")
		}
		if !s.Enabled || s.NextRunAt.IsZero() || s.Interval != req.Interval {
			s.NextRunAt = m.opts.Now().UTC().Add(d)
		}
	} else {
		s.NextRunAt = time.Time{}
	}
	s.Enabled, s.Interval, s.RetentionCount = req.Enabled, req.Interval, req.RetentionCount
	if err := m.saveSchedule(ctx, s); err != nil {
		return model.BackupScheduleStatus{}, err
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return s.status(), nil
}

func (m *Manager) CreateLocal(ctx context.Context, password string, opts model.BackupCreateOptions) (model.BackupLocalCreateResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var s schedule
	if password == "" || opts.Kind == model.BackupKindScheduled {
		var err error
		s, err = m.loadSchedule(ctx)
		if err != nil {
			return model.BackupLocalCreateResult{}, err
		}
	}
	pw := []byte(password)
	defer clear(pw)
	return m.createLocal(ctx, pw, opts, s)
}

func (m *Manager) createLocal(ctx context.Context, pw []byte, opts model.BackupCreateOptions, s schedule) (model.BackupLocalCreateResult, error) {
	if len(pw) == 0 {
		if !s.SealedPassword.IsSealed() {
			return model.BackupLocalCreateResult{}, errors.New("a backup password is required")
		}
		var err error
		pw, err = m.opts.Vault.Open(s.SealedPassword, model.AADBackupSchedulePassword)
		defer clear(pw)
		if err != nil {
			return model.BackupLocalCreateResult{}, errors.New("cannot open backup schedule password")
		}
	}
	if opts.AppVersion == "" {
		opts.AppVersion = m.opts.AppVersion
	}
	data, summary, err := create(ctx, m.opts.DataDir, m.opts.Store, m.opts.Vault, pw, opts, m.opts.Now())
	if err != nil {
		return model.BackupLocalCreateResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return model.BackupLocalCreateResult{}, err
	}
	var suffix [8]byte
	rand.Read(suffix[:])
	filename := fmt.Sprintf("blind-compass-%s-%s-%s.bcbak", summary.Kind, summary.CreatedAt.Format(backupTimestamp), hex.EncodeToString(suffix[:]))
	if err := writeFile(m.opts.DataDir, "backups", filename, data); err != nil {
		return model.BackupLocalCreateResult{}, err
	}
	result := model.BackupLocalCreateResult{
		Summary: summary,
		File:    model.BackupFileEntry{Filename: filename, Kind: summary.Kind, CreatedAt: summary.CreatedAt, SizeBytes: int64(len(data))},
	}
	if summary.Kind == model.BackupKindScheduled {
		return result, m.prune(s.RetentionCount, filename)
	}
	return result, nil
}

func (m *Manager) files() ([]model.BackupFileEntry, error) {
	dir, err := openDir(m.opts.DataDir, "backups", false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	files := make([]model.BackupFileEntry, 0, len(entries))
	modified := make(map[string]time.Time, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		match := backupFilename.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		created, err := time.Parse(backupTimestamp, match[2])
		if err != nil {
			continue
		}
		// Stat relative to the same directory descriptor used to list entries.
		var stat unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if stat.Mode&unix.S_IFMT == unix.S_IFREG {
			files = append(files, model.BackupFileEntry{Filename: name, Kind: match[1], SizeBytes: stat.Size, CreatedAt: created})
			modified[name] = time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec)
		}
	}
	slices.SortFunc(files, func(a, b model.BackupFileEntry) int {
		if order := b.CreatedAt.Compare(a.CreatedAt); order != 0 {
			return order
		}
		if order := modified[b.Filename].Compare(modified[a.Filename]); order != 0 {
			return order
		}
		return strings.Compare(a.Filename, b.Filename)
	})
	return files, nil
}

func (m *Manager) prune(retention int, created string) error {
	files, err := m.files()
	if err != nil {
		return err
	}
	// Keep the just-created file even if the clock moved backwards.
	kept := 1
	for _, file := range files {
		if file.Kind != model.BackupKindScheduled || file.Filename == created {
			continue
		}
		if kept < retention {
			kept++
			continue
		}
		if err := m.deleteFile(file.Filename); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (m *Manager) ReadFile(filename string) ([]byte, error) {
	if !backupFilename.MatchString(filename) {
		return nil, errors.New("invalid backup filename")
	}
	return readFile(m.opts.DataDir, "backups", filename, 0)
}

func (m *Manager) DeleteFile(filename string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleteFile(filename)
}

func (m *Manager) deleteFile(filename string) error {
	if !backupFilename.MatchString(filename) {
		return errors.New("invalid backup filename")
	}
	dir, err := openDir(m.opts.DataDir, "backups", false)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := regularAt(dir, filename); err != nil {
		return err
	}
	return unix.Unlinkat(int(dir.Fd()), filename, 0)
}

func (m *Manager) Start(ctx context.Context) {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if m.cancel != nil {
		return
	}
	ctx, m.cancel = context.WithCancel(ctx)
	m.done = make(chan struct{})
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if err := m.runDue(ctx); err != nil && m.opts.Logger != nil && ctx.Err() == nil {
				m.opts.Logger.Error("backup schedule check failed", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			case <-ticker.C:
			}
		}
	}()
}

func (m *Manager) Close() error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if m.cancel != nil {
		m.cancel()
		<-m.done
		m.cancel = nil
	}
	return nil
}

func (m *Manager) runDue(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.loadSchedule(ctx)
	if err != nil || !s.Enabled {
		return err
	}
	now := m.opts.Now().UTC()
	if now.Before(s.NextRunAt) {
		return nil
	}
	result, err := m.createLocal(ctx, nil, model.BackupCreateOptions{Kind: model.BackupKindScheduled}, s)
	d, _ := scheduleInterval(s.Interval)
	s.LastRunAt, s.NextRunAt = now, m.opts.Now().UTC().Add(d)
	s.LastError = ""
	if result.File.Filename != "" {
		s.LastFile = result.File.Filename
	}
	if err != nil {
		s.LastError = err.Error()
	}
	return errors.Join(err, m.saveSchedule(ctx, s))
}
