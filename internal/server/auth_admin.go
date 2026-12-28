package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

func callerAuth(r *http.Request) (kind, realm string) {
	if sess := who(r).session; sess != nil {
		return sess.kind, sess.realm
	}
	return "", ""
}

func (s *Server) checkAuthAdmission(r *http.Request, cur, next model.AuthConfig) error {
	kind, realm := callerAuth(r)
	pair := s.ctl.PairStatus()
	paired := pair.Mode == model.HAPrimary || pair.Mode == model.HASecondary
	return model.CheckAuthAdmission(cur, next, kind, realm, paired, pair.Peer, s.ctl.Store().HasSCIMAccess)
}

func (s *Server) handleRealms(w http.ResponseWriter, r *http.Request) {
	var realms []model.RealmConfig
	if decode(w, r, &realms) {
		s.changeAuth(w, r, func(auth *model.AuthConfig) bool {
			auth.Realms = realms
			return true
		})
	}
}

func (s *Server) handleLocalAuth(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LocalDisabled *bool `json:"local_disabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.LocalDisabled == nil {
		fail(w, http.StatusBadRequest, "local_disabled is required")
		return
	}
	s.changeAuth(w, r, func(auth *model.AuthConfig) bool {
		auth.LocalDisabled = *in.LocalDisabled
		return true
	})
}

func (s *Server) handleUserAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !usernameRE.MatchString(in.Username) {
		fail(w, http.StatusBadRequest, "username may use letters, digits and . _ @ - (max 64)")
		return
	}
	if msg := passwordProblem(in.Password); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	s.changeAuth(w, r, func(auth *model.AuthConfig) bool {
		if slices.ContainsFunc(auth.Users, func(u model.UserConfig) bool { return u.Username == in.Username }) {
			fail(w, http.StatusConflict, "user already exists")
			return false
		}
		s.hashing <- struct{}{}
		hash := hashPassword(in.Password)
		<-s.hashing
		auth.Users = append(auth.Users, model.UserConfig{Username: in.Username, PasswordHash: model.Secret(hash)})
		return true
	})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	s.changeAuth(w, r, func(auth *model.AuthConfig) bool {
		i := slices.IndexFunc(auth.Users, func(u model.UserConfig) bool { return u.Username == r.PathValue("username") })
		if i < 0 {
			fail(w, http.StatusNotFound, "no such user")
			return false
		}
		auth.Users = slices.Delete(auth.Users, i, i+1)
		return true
	})
}

func (s *Server) changeAuth(w http.ResponseWriter, r *http.Request, mutate func(*model.AuthConfig) bool) {
	want := ifMatch(r)
	if want <= 0 {
		fail(w, http.StatusPreconditionRequired, "If-Match with the config revision is required")
		return
	}
	secondary := s.isSecondary()
	if !secondary {
		defer s.ctl.Store().LockAuthWrite()()
	}
	cfg, rev, primaryRev, err := s.ctl.SyncedConfig(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if want > 0 && want != rev {
		s.storeError(w, model.ErrRevisionConflict)
		return
	}
	next := cfg.Clone()
	if !mutate(&next.Auth) {
		return
	}
	next = store.Normalize(next)
	dry, err := s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev, DryRun: true})
	if err != nil {
		s.storeError(w, err)
		return
	}
	if !dry.Changed {
		w.Header().Set("ETag", etag(rev))
		dry.Changes = list(dry.Changes)
		ok(w, dry)
		return
	}
	if err := s.checkAuthAdmission(r, cfg.Auth, next.Auth); err != nil {
		s.storeError(w, err)
		return
	}
	var res model.ApplyResult
	if secondary {
		pair := s.ctl.PairStatus()
		if pair.Peer == nil || !pair.Peer.Reachable {
			failPeerUnreachable(w, "")
			return
		}
		if primaryRev <= 0 || pair.Peer.Summary.Revision > primaryRev {
			s.storeError(w, model.ErrRevisionConflict)
			return
		}
		update, err := s.buildAuthUpdate(r, cfg.Auth, next.Auth, dry.Changes)
		if err != nil {
			s.storeError(w, err)
			return
		}
		if !s.verifyRevisionUnchanged(w, r, rev, primaryRev) {
			return
		}
		update.ExpectedRevision = primaryRev
		extend(w, peerCallWaitTime)
		res, err = s.ctl.ForwardAuth(r.Context(), update)
		if errors.Is(err, model.ErrPeerUnreachable) {
			failPeerUnreachable(w, "")
			return
		}
		if err != nil {
			s.storeError(w, err)
			return
		}
		if res.Changed {
			localRev, synced := s.waitForReplication(w, r, res.Revision)
			if !synced {
				return
			}
			res.Revision = localRev
		} else {
			res.Revision = rev
		}
	} else {
		res, err = s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev})
		if err != nil {
			s.storeError(w, err)
			return
		}
	}
	s.sweepSessions(r.Context())
	w.Header().Set("ETag", etag(res.Revision))
	res.Changes = list(res.Changes)
	ok(w, res)
}

func (s *Server) buildAuthUpdate(r *http.Request, cur, next model.AuthConfig, changes []string) (model.AuthUpdate, error) {
	prepared, err := prepareAuthForPrimary(cur, next, s.opts.Vault)
	if err != nil {
		return model.AuthUpdate{}, err
	}
	kind, realm := callerAuth(r)
	update := model.AuthUpdate{AuthKind: kind, AuthRealm: realm}
	if cur.LocalDisabled != next.LocalDisabled {
		update.LocalDisabled = &prepared.LocalDisabled
	}
	if slices.ContainsFunc(changes, func(c string) bool { return strings.HasPrefix(c, "auth.users") }) {
		update.Users = make([]model.AuthUserUpdate, 0, len(prepared.Users))
		for _, u := range prepared.Users {
			update.Users = append(update.Users, model.AuthUserUpdate{Username: u.Username, PasswordHash: string(u.PasswordHash)})
		}
	}
	if slices.ContainsFunc(changes, func(c string) bool { return strings.HasPrefix(c, "auth.realms") }) {
		prepared.Realms = list(prepared.Realms)
		update.Realms = &prepared.Realms
		update.RealmSecrets = make(map[string]model.AuthRealmSecrets)
		for i := range prepared.Realms {
			r := &prepared.Realms[i]
			update.RealmSecrets[r.ID] = model.AuthRealmSecrets{ClientSecret: string(r.ClientSecret), SCIMToken: string(r.SCIMToken)}
			r.ClientSecret, r.SCIMToken = "", ""
		}
	}
	return update, nil
}
