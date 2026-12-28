package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

const (
	scimUsers       = "scim_users"
	scimGroups      = "scim_groups"
	scimRevocations = "scim_revocations"
	scimMeta        = "scim_meta"

	MaxSCIMUsersPerRealm  = 2048
	MaxSCIMUsersTotal     = 4096
	MaxSCIMGroupsPerRealm = 256
	MaxSCIMGroupsTotal    = 512

	// Leave space for the config and envelope in a 32 MiB HA snapshot.
	maxSCIMSnapshotBytes = (24 << 20) - 1024
)

type realmSubject struct{ realm, value string }

type revocationTarget struct {
	realm, sub, sid string
	owner           bool
}

type scimDirectory struct {
	snap             model.SCIMSnapshot
	users            map[realmSubject]model.SCIMUser
	groups           map[realmSubject]map[string]struct{}
	activeGroups     map[realmSubject]struct{}
	revocations      map[revocationTarget]model.OIDCRevocation
	ownerRevocations map[realmSubject]model.OIDCRevocation
}

func newSCIMDirectory(snap model.SCIMSnapshot) *scimDirectory {
	d := &scimDirectory{
		snap: snap, users: make(map[realmSubject]model.SCIMUser),
		groups: make(map[realmSubject]map[string]struct{}), activeGroups: make(map[realmSubject]struct{}),
		revocations:      make(map[revocationTarget]model.OIDCRevocation),
		ownerRevocations: make(map[realmSubject]model.OIDCRevocation),
	}
	active := make(map[realmSubject]bool)
	for _, u := range snap.Users {
		if u.ExternalID != "" {
			d.users[realmSubject{u.Realm, u.ExternalID}] = u
			active[realmSubject{u.Realm, u.ID}] = u.Active
		}
	}
	for _, g := range snap.Groups {
		for _, id := range g.Members {
			key := realmSubject{g.Realm, id}
			if !active[key] {
				continue
			}
			if d.groups[key] == nil {
				d.groups[key] = make(map[string]struct{})
			}
			if k := model.GroupKey(g.DisplayName); k != "" {
				token := "key:" + k
				d.groups[key][token] = struct{}{}
				d.activeGroups[realmSubject{g.Realm, token}] = struct{}{}
			}
			if g.ExternalID != "" {
				token := "ext:" + g.ExternalID
				d.groups[key][token] = struct{}{}
				d.activeGroups[realmSubject{g.Realm, token}] = struct{}{}
			}
		}
	}
	for _, v := range snap.Revocations {
		d.revocations[revocationTarget{realm: v.Realm, sub: v.Sub, sid: v.SID}] = v
		key := realmSubject{v.Realm, v.Sub}
		if v.Sub != "" && d.ownerRevocations[key].RevokedAt.Before(v.RevokedAt) {
			d.ownerRevocations[key] = v
		}
	}
	return d
}

func cloneSCIM(snap model.SCIMSnapshot) model.SCIMSnapshot {
	snap.Users = slices.Clone(snap.Users)
	snap.Groups = slices.Clone(snap.Groups)
	for i := range snap.Groups {
		snap.Groups[i].Members = slices.Clone(snap.Groups[i].Members)
	}
	snap.Revocations = slices.Clone(snap.Revocations)
	snap.LogoutIDs = maps.Clone(snap.LogoutIDs)
	return snap
}

func loadSCIM(ctx context.Context, tx *sql.Tx) (model.SCIMSnapshot, error) {
	var snap model.SCIMSnapshot
	err := scanRows(ctx, tx, `SELECT bucket,key,value FROM kv WHERE bucket IN (?, ?, ?, ?) ORDER BY key`, func(rows *sql.Rows) error {
		var bucket, key string
		var data []byte
		if err := rows.Scan(&bucket, &key, &data); err != nil {
			return err
		}
		switch bucket {
		case scimUsers:
			var value model.SCIMUser
			if err := json.Unmarshal(data, &value); err != nil {
				return err
			}
			snap.Users = append(snap.Users, value)
		case scimGroups:
			var value model.SCIMGroup
			if err := json.Unmarshal(data, &value); err != nil {
				return err
			}
			snap.Groups = append(snap.Groups, value)
		case scimRevocations:
			var value model.OIDCRevocation
			if err := json.Unmarshal(data, &value); err != nil {
				return err
			}
			snap.Revocations = append(snap.Revocations, value)
		case scimMeta:
			switch key {
			case "revision":
				return json.Unmarshal(data, &snap.Revision)
			case "logout_ids":
				return json.Unmarshal(data, &snap.LogoutIDs)
			}
		}
		return nil
	}, scimUsers, scimGroups, scimRevocations, scimMeta)
	return snap, err
}

// WatchSCIM reports committed directory/revocation revisions, coalescing slow readers.
func (s *Store) WatchSCIM() (<-chan int64, func()) {
	return s.watch(s.scimWatchers)
}

func (s *Store) SCIMRevision() int64 { return s.scim.Load().snap.Revision }

func (s *Store) SCIMSnapshot() model.SCIMSnapshot {
	snap := cloneSCIM(s.scim.Load().snap)
	expireSCIM(&snap)
	return snap
}

func scimGroupAllowedTokens(allowed string) (keyTok, extTok string) {
	trimmed := strings.TrimSpace(allowed)
	if trimmed != "" {
		extTok = "ext:" + trimmed
	}
	if k := model.GroupKey(trimmed); k != "" {
		keyTok = "key:" + k
	}
	return keyTok, extTok
}

func (s *Store) CheckSCIMAccess(realm, sub string, allowedGroups []string) (string, bool) {
	d := s.scim.Load()
	u, ok := d.users[realmSubject{realm, sub}]
	if !ok || !u.Active {
		return "", false
	}
	groups := d.groups[realmSubject{realm, u.ID}]
	for _, allowed := range allowedGroups {
		keyTok, extTok := scimGroupAllowedTokens(allowed)
		if (keyTok != "" && hasKey(groups, keyTok)) || (extTok != "" && hasKey(groups, extTok)) {
			return u.UserName, true
		}
	}
	return u.UserName, false
}

func (s *Store) HasSCIMAccess(r model.RealmConfig) bool {
	d := s.scim.Load()
	for _, allowed := range r.AllowedGroups {
		keyTok, extTok := scimGroupAllowedTokens(allowed)
		if (keyTok != "" && hasKey(d.activeGroups, realmSubject{r.ID, keyTok})) ||
			(extTok != "" && hasKey(d.activeGroups, realmSubject{r.ID, extTok})) {
			return true
		}
	}
	return false
}

func hasKey[K comparable](m map[K]struct{}, k K) bool {
	_, ok := m[k]
	return ok
}

func revocationKey(realm, sub, sid string) string {
	// JSON strings keep arbitrary provider identifiers unambiguous.
	data, _ := json.Marshal([3]string{realm, sub, sid})
	return string(data)
}

func (s *Store) IsOIDCRevoked(realm, sub, sid string, sessionCreated time.Time) bool {
	now := time.Now()
	d := s.scim.Load()
	match := func(v model.OIDCRevocation) bool {
		return v.ExpiresAt.After(now) && !v.RevokedAt.Before(sessionCreated)
	}
	if sid == "" && sub != "" && match(d.ownerRevocations[realmSubject{realm, sub}]) ||
		sub != "" && match(d.revocations[revocationTarget{realm: realm, sub: sub, sid: ""}]) ||
		sid != "" && (match(d.revocations[revocationTarget{realm: realm, sub: "", sid: sid}]) ||
			sub != "" && match(d.revocations[revocationTarget{realm: realm, sub: sub, sid: sid}])) {
		return true
	}
	local := s.scimLocal.Load()
	if len(*local) == 0 {
		return false
	}
	return sub != "" && (match((*local)[revocationTarget{realm: realm, sub: sub, sid: ""}]) ||
		sid == "" && match((*local)[revocationTarget{realm: realm, sub: sub, owner: true}])) ||
		sid != "" && (match((*local)[revocationTarget{realm: realm, sub: "", sid: sid}]) ||
			sub != "" && match((*local)[revocationTarget{realm: realm, sub: sub, sid: sid}]))
}

func (s *Store) ApplySCIMSnapshot(ctx context.Context, snap model.SCIMSnapshot) error {
	s.scimMu.Lock()
	defer s.scimMu.Unlock()
	prior := s.scim.Load().snap
	if snap.Revision == prior.Revision && slices.Equal(snap.Users, prior.Users) &&
		slices.EqualFunc(snap.Groups, prior.Groups, equalSCIMGroup) &&
		slices.Equal(snap.Revocations, prior.Revocations) && maps.Equal(snap.LogoutIDs, prior.LogoutIDs) {
		return nil
	}
	return s.commitSCIM(ctx, prior, cloneSCIM(snap), false)
}

func (s *Store) updateSCIM(ctx context.Context, update func(*model.SCIMSnapshot) (bool, error)) error {
	s.scimMu.Lock()
	defer s.scimMu.Unlock()
	prior := s.scim.Load().snap
	next := cloneSCIM(prior)
	changed, err := update(&next)
	if err != nil || !changed {
		return err
	}
	next.Revision++
	expireSCIM(&next)
	return s.commitSCIM(ctx, prior, next, true)
}

func expireSCIM(snap *model.SCIMSnapshot) {
	now := time.Now()
	snap.Revocations = slices.DeleteFunc(snap.Revocations, func(v model.OIDCRevocation) bool {
		return !v.ExpiresAt.After(now)
	})
	maps.DeleteFunc(snap.LogoutIDs, func(_ string, deadline time.Time) bool { return !deadline.After(now) })
}

func writeSCIMDelta[T any](ctx context.Context, tx *sql.Tx, bucket string, old, next []T, key func(T) string, equal func(T, T) bool) error {
	prior := make(map[string]T, len(old))
	for _, item := range old {
		prior[key(item)] = item
	}
	for _, item := range next {
		id := key(item)
		before, ok := prior[id]
		delete(prior, id)
		if ok && equal(before, item) {
			continue
		}
		if err := putSCIM(ctx, tx, bucket, id, item); err != nil {
			return err
		}
	}
	for id := range prior {
		if _, err := tx.ExecContext(ctx, "DELETE FROM kv WHERE bucket=? AND key=?", bucket, id); err != nil {
			return err
		}
	}
	return nil
}

func putSCIM(ctx context.Context, tx *sql.Tx, bucket, key string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO kv VALUES (?, ?, ?)", bucket, key, data)
	return err
}

func scimSize(ctx context.Context, tx *sql.Tx) (int64, error) {
	var size int64
	err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(value)+1),0) FROM kv WHERE bucket IN (?, ?, ?, ?)",
		scimUsers, scimGroups, scimRevocations, scimMeta).Scan(&size)
	return size, err
}

func (s *Store) commitSCIM(ctx context.Context, prior, next model.SCIMSnapshot, enforceLimit bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var before int64
	if enforceLimit {
		before, err = scimSize(ctx, tx)
		if err != nil {
			return err
		}
	}
	if err := writeSCIM(ctx, tx, prior, next); err != nil {
		return err
	}
	if enforceLimit {
		after, err := scimSize(ctx, tx)
		if err != nil {
			return err
		}
		if after > maxSCIMSnapshotBytes && after > before {
			return model.ErrSCIMLimit
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.publishSCIM(next)
	return nil
}

func writeSCIM(ctx context.Context, tx *sql.Tx, prior, next model.SCIMSnapshot) error {
	if err := writeSCIMDelta(ctx, tx, scimUsers, prior.Users, next.Users,
		func(u model.SCIMUser) string { return u.ID },
		func(a, b model.SCIMUser) bool { return a == b }); err != nil {
		return err
	}
	if err := writeSCIMDelta(ctx, tx, scimGroups, prior.Groups, next.Groups,
		func(g model.SCIMGroup) string { return g.ID }, equalSCIMGroup); err != nil {
		return err
	}
	if err := writeSCIMDelta(ctx, tx, scimRevocations, prior.Revocations, next.Revocations,
		func(v model.OIDCRevocation) string { return revocationKey(v.Realm, v.Sub, v.SID) },
		func(a, b model.OIDCRevocation) bool { return a == b }); err != nil {
		return err
	}
	if !maps.Equal(prior.LogoutIDs, next.LogoutIDs) {
		if err := putSCIM(ctx, tx, scimMeta, "logout_ids", next.LogoutIDs); err != nil {
			return err
		}
	}
	return putSCIM(ctx, tx, scimMeta, "revision", next.Revision)
}

func (s *Store) publishSCIM(next model.SCIMSnapshot) {
	slices.SortFunc(next.Users, func(a, b model.SCIMUser) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(next.Groups, func(a, b model.SCIMGroup) int { return strings.Compare(a.ID, b.ID) })
	s.scim.Store(newSCIMDirectory(next))
	s.notifyWatchers(s.scimWatchers, next.Revision)
}

func (s *Store) SaveSCIMUser(ctx context.Context, u model.SCIMUser) (model.SCIMUser, bool, error) {
	var created bool
	err := s.updateSCIM(ctx, func(snap *model.SCIMSnapshot) (bool, error) {
		index := -1
		realmCount := 0
		for i, old := range snap.Users {
			if old.Realm != u.Realm {
				continue
			}
			realmCount++
			sameExternalID := u.ExternalID != "" && old.ExternalID == u.ExternalID
			switch {
			case u.ID != "" && u.ID == old.ID, u.ID == "" && sameExternalID:
				index = i
			case sameExternalID || strings.EqualFold(old.UserName, u.UserName):
				return false, model.ErrSCIMConflict
			}
		}
		if index >= 0 {
			old := snap.Users[index]
			u.ID, u.UpdatedAt = old.ID, old.UpdatedAt
			if u == old {
				return false, nil
			}
			u.UpdatedAt = time.Now().UTC()
			snap.Users[index] = u
		} else {
			if u.ID != "" {
				return false, model.ErrSCIMNotFound
			}
			if realmCount >= MaxSCIMUsersPerRealm || len(snap.Users) >= MaxSCIMUsersTotal {
				return false, model.ErrSCIMLimit
			}
			created = true
			u.ID, u.UpdatedAt = rand.Text(), time.Now().UTC()
			snap.Users = append(snap.Users, u)
		}
		return true, nil
	})
	return u, created, err
}

func equalSCIMGroup(a, b model.SCIMGroup) bool {
	return a.ID == b.ID && a.Realm == b.Realm && a.ExternalID == b.ExternalID &&
		a.DisplayName == b.DisplayName && a.UpdatedAt == b.UpdatedAt && slices.Equal(a.Members, b.Members)
}

func (s *Store) SaveSCIMGroup(ctx context.Context, g model.SCIMGroup) (model.SCIMGroup, bool, error) {
	var created bool
	g.Members = slices.Clone(g.Members)
	slices.Sort(g.Members)
	g.Members = slices.Compact(g.Members)
	err := s.updateSCIM(ctx, func(snap *model.SCIMSnapshot) (bool, error) {
		users := make(map[string]bool)
		for _, u := range snap.Users {
			if u.Realm == g.Realm {
				users[u.ID] = true
			}
		}
		for _, member := range g.Members {
			if !users[member] {
				return false, model.ErrSCIMMember
			}
		}
		index := -1
		realmCount := 0
		for i, old := range snap.Groups {
			if old.Realm != g.Realm {
				continue
			}
			realmCount++
			sameExternalID := g.ExternalID != "" && old.ExternalID == g.ExternalID
			switch {
			case g.ID != "" && g.ID == old.ID, g.ID == "" && sameExternalID:
				index = i
			case sameExternalID:
				return false, model.ErrSCIMConflict
			}
		}
		if index >= 0 {
			old := snap.Groups[index]
			g.ID, g.UpdatedAt = old.ID, old.UpdatedAt
			if equalSCIMGroup(g, old) {
				return false, nil
			}
			g.UpdatedAt = time.Now().UTC()
			snap.Groups[index] = g
		} else {
			if g.ID != "" {
				return false, model.ErrSCIMNotFound
			}
			if realmCount >= MaxSCIMGroupsPerRealm || len(snap.Groups) >= MaxSCIMGroupsTotal {
				return false, model.ErrSCIMLimit
			}
			created = true
			g.ID, g.UpdatedAt = rand.Text(), time.Now().UTC()
			snap.Groups = append(snap.Groups, g)
		}
		return true, nil
	})
	g.Members = slices.Clone(g.Members)
	return g, created, err
}

func (s *Store) DeleteSCIMResource(ctx context.Context, realm, collection, id string) error {
	return s.updateSCIM(ctx, func(snap *model.SCIMSnapshot) (bool, error) {
		switch collection {
		case "Users":
			n := len(snap.Users)
			snap.Users = slices.DeleteFunc(snap.Users, func(u model.SCIMUser) bool { return u.Realm == realm && u.ID == id })
			if n != len(snap.Users) {
				for i := range snap.Groups {
					g := &snap.Groups[i]
					if g.Realm == realm && slices.Contains(g.Members, id) {
						g.Members = slices.DeleteFunc(g.Members, func(member string) bool { return member == id })
						g.UpdatedAt = time.Now().UTC()
					}
				}
				return true, nil
			}
		case "Groups":
			n := len(snap.Groups)
			snap.Groups = slices.DeleteFunc(snap.Groups, func(g model.SCIMGroup) bool { return g.Realm == realm && g.ID == id })
			if n != len(snap.Groups) {
				return true, nil
			}
		}
		return false, model.ErrSCIMNotFound
	})
}

func (s *Store) ClearSCIM(ctx context.Context, realm string) error {
	return s.updateSCIM(ctx, func(snap *model.SCIMSnapshot) (bool, error) {
		n := len(snap.Users) + len(snap.Groups)
		snap.Users = slices.DeleteFunc(snap.Users, func(u model.SCIMUser) bool { return u.Realm == realm })
		snap.Groups = slices.DeleteFunc(snap.Groups, func(g model.SCIMGroup) bool { return g.Realm == realm })
		return n != len(snap.Users)+len(snap.Groups), nil
	})
}

func pruneSCIM(prior model.SCIMSnapshot, removed map[string]bool) (model.SCIMSnapshot, bool) {
	next := prior
	next.Users = slices.DeleteFunc(slices.Clone(prior.Users), func(u model.SCIMUser) bool { return removed[u.Realm] })
	next.Groups = slices.DeleteFunc(slices.Clone(prior.Groups), func(g model.SCIMGroup) bool { return removed[g.Realm] })
	next.Revocations = slices.DeleteFunc(slices.Clone(prior.Revocations), func(v model.OIDCRevocation) bool { return removed[v.Realm] })
	changed := len(next.Users) != len(prior.Users) || len(next.Groups) != len(prior.Groups) ||
		len(next.Revocations) != len(prior.Revocations)
	if changed {
		next.Revision++
	}
	return next, changed
}

func (s *Store) RevokeOIDC(ctx context.Context, v model.OIDCRevocation) error {
	_, err := s.RecordOIDCLogout(ctx, "", v)
	return err
}

func (s *Store) OIDCLogoutSeen(key string) bool {
	return s.scim.Load().snap.LogoutIDs[key].After(time.Now())
}

// RecordOIDCLogout commits the replay marker and revocation in the same revision.
func (s *Store) RecordOIDCLogout(ctx context.Context, key string, v model.OIDCRevocation) (bool, error) {
	accepted := false
	err := s.updateSCIM(ctx, func(snap *model.SCIMSnapshot) (bool, error) {
		if !v.ExpiresAt.After(time.Now()) || key != "" && snap.LogoutIDs[key].After(time.Now()) {
			return false, nil
		}
		accepted = true
		if key != "" {
			if snap.LogoutIDs == nil {
				snap.LogoutIDs = make(map[string]time.Time)
			}
			snap.LogoutIDs[key] = v.ExpiresAt
		}
		i := slices.IndexFunc(snap.Revocations, func(old model.OIDCRevocation) bool {
			return old.Realm == v.Realm && old.Sub == v.Sub && old.SID == v.SID
		})
		if i < 0 {
			snap.Revocations = append(snap.Revocations, v)
		} else if snap.Revocations[i].RevokedAt.Before(v.RevokedAt) {
			snap.Revocations[i] = v
		} else {
			return key != "", nil
		}
		return true, nil
	})
	return accepted, err
}

// RevokeOIDCLocal enforces a Secondary logout while it awaits a Primary revision.
func (s *Store) RevokeOIDCLocal(v model.OIDCRevocation) {
	s.scimMu.Lock()
	defer s.scimMu.Unlock()
	now := time.Now()
	m := maps.Clone(*s.scimLocal.Load())
	maps.DeleteFunc(m, func(_ revocationTarget, prior model.OIDCRevocation) bool { return !prior.ExpiresAt.After(now) })
	key := revocationTarget{realm: v.Realm, sub: v.Sub, sid: v.SID}
	if prior := m[key]; !prior.RevokedAt.Before(v.RevokedAt) {
		return
	}
	var oldest revocationTarget
	n := 0
	for k, prior := range m {
		if !k.owner {
			if n == 0 || prior.ExpiresAt.Before(m[oldest].ExpiresAt) {
				oldest = k
			}
			n++
		}
	}
	if n >= model.SCIMOutboxLimit {
		delete(m, oldest)
		owner := revocationTarget{realm: oldest.realm, sub: oldest.sub, owner: true}
		delete(m, owner)
		for k, prior := range m {
			if !k.owner && k.realm == owner.realm && k.sub == owner.sub && m[owner].RevokedAt.Before(prior.RevokedAt) {
				m[owner] = prior
			}
		}
	}
	m[key] = v
	owner := revocationTarget{realm: v.Realm, sub: v.Sub, owner: true}
	if v.Sub != "" && m[owner].RevokedAt.Before(v.RevokedAt) {
		m[owner] = v
	}
	s.scimLocal.Store(&m)
}
