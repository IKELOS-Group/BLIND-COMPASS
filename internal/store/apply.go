package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"blind-compass/internal/model"
)

func (s *Store) Apply(ctx context.Context, input *model.Config, opts model.ApplyOptions) (model.ApplyResult, error) {
	if input == nil {
		return model.ApplyResult{}, errors.New("config is required")
	}
	cfg := normalize(input)
	var problems validation
	validate(cfg, s.zonesDir, &problems)

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	// Take the directory lock before opening the transaction, as SCIM writers do.
	s.scimMu.Lock()
	defer s.scimMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.ApplyResult{}, fmt.Errorf("begin config apply: %w", err)
	}
	defer tx.Rollback()
	prev, rev, err := readConfig(ctx, tx)
	if err != nil {
		return model.ApplyResult{}, fmt.Errorf("read config for apply: %w", err)
	}
	checkCatalogNames(cfg.Blocklists, prev.Blocklists, &problems)
	result := model.ApplyResult{Revision: rev}
	if opts.ExpectedRevision != 0 && rev != opts.ExpectedRevision {
		return result, model.ErrRevisionConflict
	}

	stored := make(map[string]model.Secret)
	_ = prev.EachSecret(func(path, _ string, value model.Secret) (model.Secret, error) {
		stored[path] = value
		return value, nil
	})
	_ = cfg.EachSecret(func(path, aad string, value model.Secret) (model.Secret, error) {
		sealed, err := s.reconcileSecret(value, stored[path], aad)
		if err != nil {
			problems.require(false, path, err.Error())
		}
		return sealed, nil
	})
	if err := errors.Join(problems.errs...); err != nil {
		return result, err
	}

	result.Changes = configChanges(prev, cfg)
	result.Changed = len(result.Changes) != 0
	if opts.DryRun || !result.Changed {
		return result, nil
	}
	if err := writeConfig(ctx, tx, cfg); err != nil {
		return model.ApplyResult{Revision: rev}, fmt.Errorf("write config: %w", err)
	}
	removed := make(map[string]bool)
	for _, realm := range prev.Auth.Realms {
		if _, kept := cfg.Auth.Realm(realm.ID); !kept {
			removed[realm.ID] = true
		}
	}
	var directory model.SCIMSnapshot
	var pruned bool
	// A Secondary gets its directory and revision from the Primary's snapshot.
	if len(removed) != 0 && cfg.HA.Mode != model.HASecondary {
		prior := s.scim.Load().snap
		directory, pruned = pruneSCIM(prior, removed)
		if pruned {
			if err := writeSCIM(ctx, tx, prior, directory); err != nil {
				return result, fmt.Errorf("prune SCIM for removed realms: %w", err)
			}
		}
	}
	rev++
	if _, err := tx.ExecContext(ctx, "UPDATE config_revision SET revision=? WHERE singleton=1", rev); err != nil {
		return model.ApplyResult{Revision: rev - 1}, fmt.Errorf("update revision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return model.ApplyResult{Revision: rev - 1}, fmt.Errorf("commit config: %w", err)
	}
	if pruned {
		s.publishSCIM(directory)
	}
	if len(removed) != 0 {
		local := maps.Clone(*s.scimLocal.Load())
		maps.DeleteFunc(local, func(k revocationTarget, _ model.OIDCRevocation) bool { return removed[k.realm] })
		s.scimLocal.Store(&local)
	}
	result.Revision = rev
	s.notify(rev)
	return result, nil
}

func (s *Store) reconcileSecret(value, prior model.Secret, aad string) (model.Secret, error) {
	if value == "" {
		return "", nil
	}
	if value.IsRedacted() {
		if !prior.IsSealed() {
			return "", errors.New("redacted value has no stored secret")
		}
		value = prior
	}
	var plaintext []byte
	if value.IsSealed() {
		var err error
		plaintext, err = s.vault.Open(value, aad)
		if err != nil {
			clear(plaintext)
			return "", errors.New("cannot open secret")
		}
	} else {
		if strings.HasPrefix(string(value), "enc:") {
			return "", errors.New("cannot open secret")
		}
		plaintext = []byte(value)
	}
	defer clear(plaintext)
	if len(plaintext) == 0 {
		return "", errors.New("encrypted secret is empty")
	}
	if err := validSecretValue(aad, plaintext); err != nil {
		return "", err
	}
	if value == prior {
		return prior, nil
	}
	if prior.IsSealed() {
		old, err := s.vault.Open(prior, aad)
		match := err == nil && subtle.ConstantTimeCompare(old, plaintext) == 1
		clear(old)
		if match {
			return prior, nil
		}
	}
	if value.IsSealed() {
		return value, nil
	}
	result, err := s.vault.Seal(plaintext, aad)
	if err != nil || !result.IsSealed() {
		return "", errors.New("cannot seal secret")
	}
	return result, nil
}

func configChanges(prev, next *model.Config) []string {
	var changes []string
	before, after := singletonConfig(prev), singletonConfig(next)
	before.Auth, after.Auth = model.AuthConfig{}, model.AuthConfig{}
	oldSettings, newSettings := settings(&before), settings(&after)
	for i, setting := range newSettings {
		if !reflect.DeepEqual(oldSettings[i].target, setting.target) {
			changes = append(changes, setting.key+": updated")
		}
	}
	changes = append(changes, itemChanges("listeners", prev.Listeners, next.Listeners, func(l model.ListenerConfig) string { return l.Name })...)
	changes = append(changes, itemChanges("views", prev.Views, next.Views, func(v model.ViewConfig) string { return v.Name })...)
	changes = append(changes, itemChanges("zones", prev.Zones, next.Zones, func(z model.ZoneConfig) string { return z.Name })...)
	changes = append(changes, itemChanges("blocklists", prev.Blocklists, next.Blocklists, func(b model.BlocklistConfig) string { return b.Name })...)
	if !reflect.DeepEqual(prev.Rules, next.Rules) {
		changes = append(changes, "rules: updated")
	}
	changes = append(changes, itemChanges("vpn.profiles", prev.VPN.Profiles, next.VPN.Profiles, func(p model.WireGuardProfile) string { return p.Name })...)
	changes = append(changes, itemChanges("upstream.relays", prev.Upstream.Relays, next.Upstream.Relays, func(h model.HopStamp) string { return h.Name })...)
	changes = append(changes, itemChanges("upstream.resolvers", prev.Upstream.Resolvers, next.Upstream.Resolvers, func(h model.HopStamp) string { return h.Name })...)
	if prev.Auth.LocalDisabled != next.Auth.LocalDisabled {
		changes = append(changes, "auth.local_disabled: updated")
	}
	changes = append(changes, itemChanges("auth.realms", prev.Auth.Realms, next.Auth.Realms, func(r model.RealmConfig) string { return r.ID })...)
	return append(changes, itemChanges("auth.users", prev.Auth.Users, next.Auth.Users, func(u model.UserConfig) string { return u.Username })...)
}

func itemChanges[T any](path string, prev, next []T, name func(T) string) []string {
	group := func(items []T) (map[string][]T, []string) {
		itemsByName := make(map[string][]T)
		order := make([]string, 0, len(items))
		for _, item := range items {
			key := name(item)
			itemsByName[key] = append(itemsByName[key], item)
			order = append(order, key)
		}
		return itemsByName, order
	}
	oldItems, oldOrder := group(prev)
	newItems, newOrder := group(next)
	var changes []string
	seen := make(map[string]bool)
	for _, key := range slices.Concat(newOrder, oldOrder) {
		if seen[key] {
			continue
		}
		seen[key] = true
		label := fmt.Sprintf("%s[%s]: ", path, key)
		switch {
		case oldItems[key] == nil:
			changes = append(changes, label+"added")
		case newItems[key] == nil:
			changes = append(changes, label+"removed")
		case !reflect.DeepEqual(oldItems[key], newItems[key]):
			changes = append(changes, label+"updated")
		}
	}
	oldCommon := slices.DeleteFunc(oldOrder, func(key string) bool { return newItems[key] == nil })
	newCommon := slices.DeleteFunc(newOrder, func(key string) bool { return oldItems[key] == nil })
	if !slices.Equal(oldCommon, newCommon) && len(oldCommon) == len(newCommon) {
		changes = append(changes, path+": reordered")
	}
	return changes
}
