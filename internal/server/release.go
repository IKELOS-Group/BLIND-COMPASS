package server

import (
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"blind-compass/internal/model"
)

const maxBackupBody = 96 << 20

func (s *Server) releaseCtl(w http.ResponseWriter) (model.ReleaseController, bool) {
	rc, ok := s.ctl.(model.ReleaseController)
	if !ok {
		fail(w, http.StatusNotImplemented, "onboarding and recovery endpoints are not available")
		return nil, false
	}
	return rc, true
}

func (s *Server) callerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.proxied(r) {
		if a, err := netip.ParseAddr(lastForwarded(r, "X-Forwarded-For")); err == nil {
			return a.Unmap().WithZone("").String()
		}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return ""
}

func decodeLimit(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" && ct != "application/merge-patch+json" {
		fail(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			fail(w, http.StatusBadRequest, "cannot read request body")
		}
		return false
	}
	defer clear(data)
	if err := strict(data, v); err != nil {
		fail(w, http.StatusBadRequest, "invalid request: "+scrub(err.Error()))
		return false
	}
	return true
}

func normalizeOnboardingStatus(st *model.OnboardingStatus) {
	st.State.CompletedSteps = list(st.State.CompletedSteps)
	st.RemainingSteps = list(st.RemainingSteps)
	st.SuggestedCIDRs = list(st.SuggestedCIDRs)
	st.Preflight = list(st.Preflight)
	st.Profiles = list(st.Profiles)
	for i := range st.Profiles {
		st.Profiles[i].Protections = list(st.Profiles[i].Protections)
		st.Profiles[i].CatalogLists = list(st.Profiles[i].CatalogLists)
	}
}

func (s *Server) handleOnboardingGet(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	st, err := rc.OnboardingStatus(r.Context(), s.callerIP(r))
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not load onboarding status")
		return
	}
	normalizeOnboardingStatus(&st)
	ok(w, st)
}

func (s *Server) handleOnboardingPut(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var patch model.OnboardingUpdate
	if !decode(w, r, &patch) {
		return
	}
	st, err := rc.UpdateOnboarding(r.Context(), s.callerIP(r), patch)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	normalizeOnboardingStatus(&st)
	ok(w, st)
}

func (s *Server) handleOnboardingVerifyVPN(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	extend(w, slowOp)
	ctx, cancel := context.WithTimeout(r.Context(), testLimit)
	defer cancel()
	res, err := rc.VerifyOnboardingVPN(ctx, s.callerIP(r), in.Name)
	if err != nil {
		diagError(w, err)
		return
	}
	res.Answers = list(res.Answers)
	res.Hints = list(res.Hints)
	normalizeOnboardingStatus(&res.Onboarding)
	ok(w, res)
}

func (s *Server) handleOnboardingConfirmLANDNS(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	if s.isSecondary() {
		fail(w, http.StatusConflict, "LAN DNS setup wizard changes must be confirmed on the Primary or a standalone Node")
		return
	}
	var req model.LANConfirmRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := rc.ConfirmLANDNS(r.Context(), s.callerIP(r), req)
	if err != nil {
		if _, isValidation := err.(interface{ Unwrap() []error }); isValidation || errors.Is(err, model.ErrRevisionConflict) {
			s.storeError(w, err)
			return
		}
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	normalizeOnboardingStatus(&res.Onboarding)
	ok(w, res)
}

func (s *Server) handleOnboardingApplyPrivacy(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	if s.isSecondary() {
		fail(w, http.StatusConflict, "shared protection profiles must be applied on the Primary or a standalone Node")
		return
	}
	var req model.PrivacyApplyRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := rc.ApplyPrivacyChoices(r.Context(), req)
	if err != nil {
		if _, isValidation := err.(interface{ Unwrap() []error }); isValidation || errors.Is(err, model.ErrRevisionConflict) {
			s.storeError(w, err)
			return
		}
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	res.Changes = list(res.Changes)
	ok(w, res)
}

func (s *Server) handleOnboardingVerifyDevice(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var req model.DeviceVerifyRequest
	if !decode(w, r, &req) {
		return
	}
	res, err := rc.VerifyOnboardingDevice(r.Context(), s.callerIP(r), req)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	normalizeOnboardingStatus(&res.Onboarding)
	ok(w, res)
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	rep, err := rc.Diagnostics(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not evaluate diagnostics")
		return
	}
	rep.Checks = list(rep.Checks)
	ok(w, rep)
}

func (s *Server) handleSupportReport(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	rep, err := rc.SupportReport(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not generate support report")
		return
	}
	rep.Included = list(rep.Included)
	rep.Redacted = list(rep.Redacted)
	rep.Diagnostics.Checks = list(rep.Diagnostics.Checks)
	ok(w, rep)
}

func (s *Server) handleBackupsOverview(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	ov, err := rc.BackupsOverview(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not load backup status")
		return
	}
	ov.Files = list(ov.Files)
	ok(w, ov)
}

func (s *Server) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var req model.BackupScheduleUpdate
	if !decode(w, r, &req) {
		return
	}
	st, err := rc.UpdateBackupSchedule(r.Context(), req)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	ok(w, st)
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Password            string `json:"password"`
		Kind                string `json:"kind,omitempty"`
		IncludeQueryHistory bool   `json:"include_query_history,omitempty"`
	}
	if !decode(w, r, &in) {
		return
	}
	extend(w, slowOp)
	res, err := rc.ExportBackup(r.Context(), in.Password, model.BackupCreateOptions{
		Kind:                in.Kind,
		IncludeQueryHistory: in.IncludeQueryHistory,
	})
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	ok(w, res)
}

func (s *Server) handleBackupCreateLocal(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Kind                string `json:"kind,omitempty"`
		Password            string `json:"password,omitempty"`
		IncludeQueryHistory bool   `json:"include_query_history,omitempty"`
	}
	if !decode(w, r, &in) {
		return
	}
	extend(w, slowOp)
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = model.BackupKindPreUpgrade
	}
	res, err := rc.CreateLocalBackup(r.Context(), in.Password, model.BackupCreateOptions{
		Kind:                kind,
		IncludeQueryHistory: in.IncludeQueryHistory,
	})
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	ok(w, res)
}

func (s *Server) handleBackupFileDownload(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	filename := r.PathValue("filename")
	data, err := rc.ReadLocalBackup(r.Context(), filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fail(w, http.StatusNotFound, "backup file not found")
			return
		}
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_, _ = w.Write(data)
}

func (s *Server) handleBackupFileDelete(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	filename := r.PathValue("filename")
	if err := rc.DeleteLocalBackup(r.Context(), filename); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fail(w, http.StatusNotFound, "backup file not found")
			return
		}
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	ok(w, struct{}{})
}

func (s *Server) handleBackupVerify(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Backup   string `json:"backup"`
		Password string `json:"password"`
	}
	if !decodeLimit(w, r, maxBackupBody, &in) {
		return
	}
	extend(w, slowOp)
	summary, err := rc.VerifyBackup(r.Context(), []byte(in.Backup), in.Password)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	ok(w, summary)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Backup   string `json:"backup"`
		Password string `json:"password"`
	}
	if !decodeLimit(w, r, maxBackupBody, &in) {
		return
	}
	extend(w, slowOp)
	res, err := rc.RestoreBackup(r.Context(), []byte(in.Backup), in.Password)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	s.sweepSessions(r.Context())
	res.Warnings = list(res.Warnings)
	ok(w, res)
}

func (s *Server) handleSetupRestore(w http.ResponseWriter, r *http.Request) {
	rc, okCtl := s.releaseCtl(w)
	if !okCtl {
		return
	}
	var in struct {
		Token    string `json:"token"`
		Backup   string `json:"backup"`
		Password string `json:"password"`
	}
	if !decodeLimit(w, r, maxBackupBody, &in) {
		return
	}
	limits := map[string]int{"setup:" + s.clientKey(r): 5}
	if wait := s.reserve(limits); wait > 0 {
		tooMany(w, wait)
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if !cfg.Auth.SetupRequired() {
		fail(w, http.StatusConflict, "setup already completed; sign in to restore a backup")
		return
	}
	if s.setupToken == "" || !equal(in.Token, s.setupToken) {
		fail(w, http.StatusForbidden, "wrong setup token")
		return
	}
	extend(w, slowOp)
	summary, err := rc.VerifyBackup(r.Context(), []byte(in.Backup), in.Password)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	if summary.UsersCount == 0 && summary.RealmsCount == 0 {
		fail(w, http.StatusUnprocessableEntity, "backup has no administrator accounts or realms; create an administrator first, then restore")
		return
	}
	res, err := rc.RestoreBackup(r.Context(), []byte(in.Backup), in.Password)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	after, _, err := s.ctl.Store().Load(r.Context())
	if err == nil && !after.Auth.SetupRequired() {
		s.clearSetupToken()
	}
	s.forget(limits)
	s.sweepSessions(r.Context())
	res.Warnings = list(res.Warnings)
	ok(w, res)
}
