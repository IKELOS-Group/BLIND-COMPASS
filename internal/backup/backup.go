package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"golang.org/x/sys/unix"
)

const (
	zoneLimit  = 8 << 20
	listLimit  = 16 << 20
	queryLimit = 64 << 20
	apiTokens  = "api_tokens"

	// The dot segment marks a list URL rooted at the destination's lists directory.
	portableListPrefix = "/./"
)

func Create(ctx context.Context, dataDir string, st model.ConfigStore, v model.SecretVault, password string, opts model.BackupCreateOptions) ([]byte, model.BackupSummary, error) {
	pw := []byte(password)
	defer clear(pw)
	return create(ctx, dataDir, st, v, pw, opts, time.Now())
}

func create(ctx context.Context, dataDir string, st model.ConfigStore, v model.SecretVault, password []byte, opts model.BackupCreateOptions, now time.Time) ([]byte, model.BackupSummary, error) {
	if err := validatePassword(password); err != nil {
		return nil, model.BackupSummary{}, err
	}
	if opts.Kind == "" {
		opts.Kind = model.BackupKindManual
	}
	if !validKind(opts.Kind) {
		return nil, model.BackupSummary{}, errors.New("invalid backup kind")
	}
	cfg, _, err := st.Load(ctx)
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	plain := cfg.Clone()
	plain.Zones = slices.Clone(cfg.Zones)
	plain.Blocklists = slices.Clone(cfg.Blocklists)
	plain.Auth.ExportExplicit = true
	defer forgetSecrets(plain)
	err = plain.EachSecret(func(path, aad string, s model.Secret) (model.Secret, error) {
		if s == "" {
			return "", nil
		}
		secret, err := v.Open(s, aad)
		defer clear(secret)
		value := model.Secret(secret)
		if err != nil || !utf8.Valid(secret) || !value.IsPlaintext() || strings.HasPrefix(string(value), "enc:") {
			return "", fmt.Errorf("cannot export secret at %s", path)
		}
		return value, nil
	})
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	p := payload{
		IncludesQueryHistory: opts.IncludeQueryHistory,
		ZoneFiles:            make(map[string][]byte), ListFiles: make(map[string][]byte),
	}
	defer p.clear()
	if err := collectFiles(dataDir, plain, &p); err != nil {
		return nil, model.BackupSummary{}, err
	}
	data, err := store.ExportPlaintextYAML(plain)
	if err != nil {
		return nil, model.BackupSummary{}, errors.New("cannot export backup configuration")
	}
	defer clear(data)
	p.ConfigYAML = string(data)
	p.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	p.APITokens, err = st.KVList(ctx, apiTokens)
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	p.SCIM = st.SCIMSnapshot()
	p.Onboarding, err = st.KVGet(ctx, model.KVOnboardingBucket, model.KVOnboardingKey)
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	if err := validatePayload(plain, &p); err != nil {
		return nil, model.BackupSummary{}, err
	}
	h := makeHeader(opts.Kind, opts.AppVersion, now)
	out, err := encrypt(h, &p, password)
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	return out, summarize(h, plain, &p), nil
}

func collectFiles(dataDir string, cfg *model.Config, p *payload) error {
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		if z.File == "" {
			continue
		}
		name, err := relativePath(filepath.Join(dataDir, "zones"), z.File)
		if err != nil || !safePath(name) {
			return errors.New("invalid backup zone path")
		}
		z.File = name
		if _, found := p.ZoneFiles[name]; !found {
			data, err := readFile(dataDir, "zones", name, zoneLimit)
			if err != nil {
				return fmt.Errorf("back up zone file: %w", err)
			}
			p.ZoneFiles[name] = data
		}
	}
	for i := range cfg.Blocklists {
		b := &cfg.Blocklists[i]
		u, err := url.Parse(b.URL)
		if err != nil || u.Scheme != "file" {
			continue
		}
		path := u.Path
		if u.Host != "" && u.Host != "localhost" {
			path = u.Host + path
		}
		name, err := relativePath(filepath.Join(dataDir, "lists"), path)
		if err != nil {
			continue
		}
		if !safePath(name) {
			return errors.New("invalid backup list path")
		}
		b.URL = (&url.URL{Scheme: "file", Path: portableListPrefix + name}).String()
		if _, found := p.ListFiles[name]; !found {
			data, err := readFile(dataDir, "lists", name, listLimit)
			switch {
			case err == nil:
				p.ListFiles[name] = data
			case !errors.Is(err, os.ErrNotExist):
				return fmt.Errorf("back up list file: %w", err)
			}
		}
	}
	if p.IncludesQueryHistory && cfg.Telemetry.PersistQueries {
		data, err := readFile(dataDir, "logs", queryName(cfg), queryLimit)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("back up query history: %w", err)
		}
		p.QueryHistory = data
	}
	return nil
}

func Verify(data []byte, password string) (model.BackupSummary, error) {
	var p payload
	defer p.clear()
	cfg, summary, err := verify(data, password, &p)
	if cfg != nil {
		forgetSecrets(cfg)
	}
	return summary, err
}

func verify(data []byte, password string, p *payload) (*model.Config, model.BackupSummary, error) {
	pw := []byte(password)
	defer clear(pw)
	if err := validatePassword(pw); err != nil {
		return nil, model.BackupSummary{}, err
	}
	h, err := decrypt(data, pw, p)
	if err != nil {
		return nil, model.BackupSummary{}, err
	}
	yaml := []byte(p.ConfigYAML)
	defer clear(yaml)
	if fmt.Sprintf("%x", sha256.Sum256(yaml)) != p.SHA256 {
		return nil, model.BackupSummary{}, errors.New("backup configuration checksum mismatch")
	}
	p.ConfigYAML = ""
	cfg, err := store.ParseYAML(yaml)
	if err != nil {
		return nil, model.BackupSummary{}, errors.New("invalid backup configuration YAML")
	}
	if err := validatePayload(cfg, p); err != nil {
		forgetSecrets(cfg)
		return nil, model.BackupSummary{}, err
	}
	return cfg, summarize(h, cfg, p), nil
}

func validatePayload(cfg *model.Config, p *payload) error {
	if err := cfg.EachSecret(func(_, _ string, s model.Secret) (model.Secret, error) {
		if s != "" && (!s.IsPlaintext() || strings.HasPrefix(string(s), "enc:")) {
			return s, errors.New("backup contains a non-portable configuration secret")
		}
		return s, nil
	}); err != nil {
		return err
	}
	if !validFiles(p.ZoneFiles, zoneLimit) {
		return errors.New("invalid bundled zone file")
	}
	if !validFiles(p.ListFiles, listLimit) {
		return errors.New("invalid bundled list file")
	}
	if len(p.QueryHistory) > queryLimit || (len(p.QueryHistory) > 0 &&
		(!p.IncludesQueryHistory || !cfg.Telemetry.PersistQueries || !safePath(queryName(cfg)))) {
		return errors.New("invalid bundled query history")
	}
	for _, b := range cfg.Blocklists {
		if name, portable := portableList(b.URL); portable && !safePath(name) {
			return errors.New("invalid portable list URL")
		}
	}
	// Validate both the original inline zone text and the bundled file text.
	if err := store.Validate(cfg); err != nil {
		return errors.New("invalid backup configuration")
	}
	if slices.ContainsFunc(cfg.Zones, func(z model.ZoneConfig) bool { return z.File != "" }) {
		withFiles := *cfg
		withFiles.Zones = slices.Clone(cfg.Zones)
		for i := range withFiles.Zones {
			z := &withFiles.Zones[i]
			if z.File != "" {
				data, ok := p.ZoneFiles[z.File]
				if !ok {
					return errors.New("backup is missing a configured zone file")
				}
				z.Raw = string(data)
				z.File = ""
			}
		}
		if err := store.Validate(&withFiles); err != nil {
			return errors.New("invalid bundled zone data")
		}
	}
	return validateSCIM(p.SCIM)
}

func validFiles(files map[string][]byte, limit int) bool {
	for name, data := range files {
		if !safePath(name) || len(data) > limit {
			return false
		}
		for parent := filepath.Dir(name); parent != "."; parent = filepath.Dir(parent) {
			if _, conflict := files[parent]; conflict {
				return false
			}
		}
	}
	return true
}

func validateSCIM(s model.SCIMSnapshot) error {
	invalid := errors.New("invalid backup SCIM directory")
	if s.Revision < 0 {
		return invalid
	}
	users := make(map[string]string, len(s.Users))
	for _, u := range s.Users {
		if u.ID == "" || strings.TrimSpace(u.UserName) == "" || !model.ValidRealmID(u.Realm) || users[u.ID] != "" {
			return invalid
		}
		users[u.ID] = u.Realm
	}
	groups := make(map[string]bool, len(s.Groups))
	for _, g := range s.Groups {
		if g.ID == "" || !model.ValidRealmID(g.Realm) || groups[g.ID] {
			return invalid
		}
		groups[g.ID] = true
		for _, id := range g.Members {
			if users[id] != g.Realm {
				return invalid
			}
		}
	}
	revocations := make(map[[3]string]bool, len(s.Revocations))
	for _, r := range s.Revocations {
		key := [3]string{r.Realm, r.Sub, r.SID}
		if !model.ValidRealmID(r.Realm) || (r.Sub == "" && r.SID == "") ||
			!r.ExpiresAt.After(r.RevokedAt) || revocations[key] {
			return invalid
		}
		revocations[key] = true
	}
	return nil
}

func summarize(h header, cfg *model.Config, p *payload) model.BackupSummary {
	created, _ := time.Parse(time.RFC3339Nano, h.CreatedAt)
	return model.BackupSummary{
		Format: h.Format, FormatVersion: h.Version, Kind: h.Kind, CreatedAt: created, AppVersion: h.AppVersion,
		SiteName: cfg.Site.Name, UsersCount: len(cfg.Auth.Users), RealmsCount: len(cfg.Auth.Realms),
		VPNProfilesCount: len(cfg.VPN.Profiles), MullvadEnabled: cfg.VPN.Mullvad != nil && !cfg.VPN.Mullvad.Disabled,
		ListenersCount: len(cfg.Listeners), ViewsCount: len(cfg.Views), ZonesCount: len(cfg.Zones),
		ZoneFilesCount: len(p.ZoneFiles), BlocklistsCount: len(cfg.Blocklists), RulesCount: len(cfg.Rules),
		ProtectionsCount: len(cfg.Protections.Enabled), IncludesQueryHistory: p.IncludesQueryHistory,
	}
}

func Restore(ctx context.Context, dataDir string, st model.ConfigStore, _ model.SecretVault, data []byte, password string) (out model.BackupRestoreResult, err error) {
	var p payload
	defer p.clear()
	cfg, summary, err := verify(data, password, &p)
	if err != nil {
		return model.BackupRestoreResult{}, err
	}
	defer forgetSecrets(cfg)
	base, err := filepath.Abs(dataDir)
	if err != nil {
		return model.BackupRestoreResult{}, err
	}
	for i := range cfg.Blocklists {
		b := &cfg.Blocklists[i]
		if name, portable := portableList(b.URL); portable {
			b.URL = (&url.URL{Scheme: "file", Path: filepath.Join(base, "lists", name)}).String()
		}
	}

	unlock := st.LockAuthWrite()
	defer unlock()
	if err := ctx.Err(); err != nil {
		return model.BackupRestoreResult{}, err
	}
	// Keep the old files until the destination store accepts the configuration.
	var files restoreFiles
	committed := false
	defer func() {
		if cleanup := files.finish(committed); cleanup != nil {
			if committed {
				out.Warnings = append(out.Warnings, "could not clean up temporary restore files")
			} else {
				err = errors.Join(err, fmt.Errorf("undo restored files: %w", cleanup))
			}
		}
	}()
	for name, data := range p.ZoneFiles {
		if err := replaceFile(&files, dataDir, "zones", name, data); err != nil {
			return model.BackupRestoreResult{}, fmt.Errorf("restore zone file: %w", err)
		}
	}
	for name, data := range p.ListFiles {
		if err := replaceFile(&files, dataDir, "lists", name, data); err != nil {
			return model.BackupRestoreResult{}, fmt.Errorf("restore list file: %w", err)
		}
	}
	if len(p.QueryHistory) > 0 {
		if err := replaceFile(&files, dataDir, "logs", queryName(cfg), p.QueryHistory); err != nil {
			return model.BackupRestoreResult{}, fmt.Errorf("restore query history: %w", err)
		}
	}
	// Apply seals plaintext using the vault attached to the destination store.
	res, err := st.Apply(ctx, cfg, model.ApplyOptions{})
	if err != nil {
		return model.BackupRestoreResult{}, fmt.Errorf("apply backup configuration: %w", err)
	}
	committed = true
	if err := restoreState(ctx, st, cfg, &p); err != nil {
		return model.BackupRestoreResult{}, err
	}
	result := model.BackupRestoreResult{Revision: res.Revision, Summary: summary, Warnings: []string{}}
	if !cfg.Auth.SetupRequired() {
		if err := os.Remove(filepath.Join(dataDir, "setup-token")); err != nil && !errors.Is(err, os.ErrNotExist) {
			result.Warnings = append(result.Warnings, "could not remove the setup token file")
		}
	}
	return result, nil
}

func restoreState(ctx context.Context, st model.ConfigStore, cfg *model.Config, p *payload) error {
	old, err := st.KVList(ctx, apiTokens)
	if err != nil {
		return err
	}
	defer func() {
		for _, value := range old {
			clear(value)
		}
	}()
	for key, value := range p.APITokens {
		if err := st.KVPut(ctx, apiTokens, key, value); err != nil {
			return err
		}
	}
	for key := range old {
		if _, retained := p.APITokens[key]; !retained {
			if err := st.KVDelete(ctx, apiTokens, key); err != nil {
				return err
			}
		}
	}
	s := p.SCIM
	if s.Revision > 0 || len(s.Users)+len(s.Groups)+len(s.Revocations)+len(s.LogoutIDs) > 0 {
		if err := st.ApplySCIMSnapshot(ctx, s); err != nil {
			return err
		}
	}
	if len(p.Onboarding) == 0 && !cfg.Auth.SetupRequired() &&
		(slices.ContainsFunc(cfg.VPN.Profiles, func(p model.WireGuardProfile) bool { return !p.Disabled }) ||
			cfg.VPN.Mullvad != nil && !cfg.VPN.Mullvad.Disabled) {
		p.Onboarding, err = json.Marshal(model.OnboardingState{Started: true, Completed: true, UpdatedAt: time.Now().UTC()})
		if err != nil {
			return err
		}
	}
	if len(p.Onboarding) > 0 {
		return st.KVPut(ctx, model.KVOnboardingBucket, model.KVOnboardingKey, p.Onboarding)
	}
	return nil
}

func forgetSecrets(cfg *model.Config) {
	_ = cfg.EachSecret(func(_, _ string, _ model.Secret) (model.Secret, error) { return "", nil })
}

func queryName(cfg *model.Config) string {
	if cfg.Telemetry.PersistPath == "" {
		return "queries.jsonl"
	}
	return cfg.Telemetry.PersistPath
}

func portableList(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || u.Host != "" {
		return "", false
	}
	return strings.CutPrefix(u.Path, portableListPrefix)
}

func relativePath(base, path string) (string, error) {
	if filepath.IsAbs(path) {
		abs, err := filepath.Abs(base)
		if err != nil {
			return "", err
		}
		path, err = filepath.Rel(abs, path)
		if err != nil {
			return "", err
		}
	}
	if !filepath.IsLocal(path) {
		return "", errors.New("file is outside the backup directory")
	}
	return path, nil
}

func safePath(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, '\\') || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Walk directory descriptors with O_NOFOLLOW so every component, including
// nested directories supplied by the backup, is checked at open time.
func openDir(dataDir, relative string, create bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(dataDir, flags, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(relative, "/") {
		if create {
			if err := unix.Mkdirat(fd, part, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				unix.Close(fd)
				return nil, err
			}
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), relative), nil
}

func fileParent(dataDir, category, name string, create bool) (*os.File, error) {
	if !safePath(name) {
		return nil, errors.New("unsafe backup file path")
	}
	return openDir(dataDir, filepath.Join(category, filepath.Dir(name)), create)
}

func regularAt(dir *os.File, name string) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("backup path must be a regular file")
	}
	return nil
}

func readFile(dataDir, category, name string, limit int64) ([]byte, error) {
	dir, err := fileParent(dataDir, category, name, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name = filepath.Base(name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (limit > 0 && info.Size() > limit) {
		return nil, errors.New("backup path is not a regular file within the size limit")
	}
	var reader io.Reader = file
	if limit > 0 {
		reader = io.LimitReader(file, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil || (limit > 0 && int64(len(data)) > limit) {
		clear(data)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("backup file exceeds size limit")
	}
	return data, nil
}

// A sibling hard link preserves the original inode without duplicating large
// files. Reopen the parent on cleanup to bound the number of open descriptors.
type restoreFiles []func(commit bool) error

func (files restoreFiles) finish(commit bool) error {
	var err error
	for _, undo := range slices.Backward(files) {
		err = errors.Join(err, undo(commit))
	}
	return err
}

func writeFile(dataDir, category, name string, data []byte) error {
	return replaceFile(nil, dataDir, category, name, data)
}

func replaceFile(files *restoreFiles, dataDir, category, path string, data []byte) error {
	name := path
	dir, err := fileParent(dataDir, category, name, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	name = filepath.Base(name)
	err = regularAt(dir, name)
	exists := err == nil
	if !exists && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var suffix [8]byte
	rand.Read(suffix[:])
	temp := ".backup-" + hex.EncodeToString(suffix[:])
	fd := int(dir.Fd())
	tmp, err := unix.Openat(fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(fd, temp, 0)
	file := os.NewFile(uintptr(tmp), temp)
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	old := temp + ".old"
	if files != nil && exists {
		if err := unix.Linkat(fd, name, fd, old, 0); err != nil {
			return err
		}
	}
	if err := unix.Renameat(fd, temp, fd, name); err != nil {
		if files != nil && exists {
			err = errors.Join(err, unix.Unlinkat(fd, old, 0))
		}
		return err
	}
	if files != nil {
		*files = append(*files, func(commit bool) error {
			if commit && !exists {
				return nil
			}
			parent, err := fileParent(dataDir, category, path, false)
			if err != nil {
				return err
			}
			defer parent.Close()
			fd := int(parent.Fd())
			switch {
			case commit:
				err = unix.Unlinkat(fd, old, 0)
			case exists:
				err = unix.Renameat(fd, old, fd, name)
			default:
				err = unix.Unlinkat(fd, name, 0)
			}
			return errors.Join(err, parent.Sync())
		})
	}
	return dir.Sync()
}
