package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

const defaultReplicationWait = 15 * time.Second

// replicatedSections lists config sections owned by the Primary and replicated
// to the Secondary. Edits to these sections on a Secondary are forwarded.
var replicatedSections = map[string]bool{
	"site":              true,
	"views":             true,
	"zones":             true,
	"reverse_resolvers": true,
	"blocklists":        true,
	"rules":             true,
	"blocking":          true,
	"protections":       true,
	"upstream":          true,
	"cache":             true,
	"dnssec":            true,
	"vpn":               true,
	"archive":           true,
	"assistant":         true,
}

func (s *Server) isSecondary() bool {
	return s.ctl.HAStatus().Mode == model.HASecondary
}

// prepareForwardRevision checks the Secondary's local If-Match revision,
// verifies the Primary is reachable, and verifies this Secondary has applied
// the Primary's current revision before forwarding a shared-settings write.
// The local config/revision and applied Primary revision are read as one
// consistent pair, and 409 is returned if either moves during preparation.
func (s *Server) prepareForwardRevision(w http.ResponseWriter, r *http.Request, requireIfMatch bool) (localCfg *model.Config, localRev, primaryRev int64, ok bool) {
	if isPeerCall(r) {
		fail(w, http.StatusConflict, "replicated settings must be edited on the Primary")
		return nil, 0, 0, false
	}
	want := ifMatch(r)
	if requireIfMatch && want <= 0 {
		fail(w, http.StatusPreconditionRequired, "If-Match with the config revision is required")
		return nil, 0, 0, false
	}
	if !requireIfMatch && want < 0 {
		fail(w, http.StatusBadRequest, "malformed If-Match")
		return nil, 0, 0, false
	}
	cfg, rev, applied, err := s.ctl.SyncedConfig(r.Context())
	if err != nil {
		s.storeError(w, err)
		return nil, 0, 0, false
	}
	if want > 0 && want != rev {
		s.storeError(w, model.ErrRevisionConflict)
		return nil, 0, 0, false
	}
	pair := s.ctl.PairStatus()
	if pair.Peer == nil || !pair.Peer.Reachable {
		failPeerUnreachable(w, "The Primary is unreachable; shared settings can only be changed when the Primary is online.")
		return nil, 0, 0, false
	}
	if applied <= 0 || pair.Peer.Summary.Revision > applied {
		s.storeError(w, model.ErrRevisionConflict)
		return nil, 0, 0, false
	}
	if !s.verifyRevisionUnchanged(w, r, rev, applied) {
		return nil, 0, 0, false
	}
	return cfg, rev, applied, true
}

func (s *Server) verifyRevisionUnchanged(w http.ResponseWriter, r *http.Request, localRev, primaryRev int64) bool {
	_, curLocal, curPrimary, err := s.ctl.SyncedConfig(r.Context())
	if err != nil {
		s.storeError(w, err)
		return false
	}
	if curLocal != localRev || curPrimary != primaryRev {
		s.storeError(w, model.ErrRevisionConflict)
		return false
	}
	return true
}

func (s *Server) waitForReplication(w http.ResponseWriter, r *http.Request, primaryRev int64) (int64, bool) {
	return s.waitForReplicationWithContext(w, r, primaryRev, "change", false)
}

func (s *Server) waitForReplicationWithContext(w http.ResponseWriter, r *http.Request, primaryRev int64, savedLabel string, pendingLocal bool) (int64, bool) {
	verb := "were"
	if savedLabel == "change" {
		verb = "was"
	}
	waitCtx, cancel := context.WithTimeout(r.Context(), s.opts.ReplicationWait)
	defer cancel()
	if err := s.ctl.WaitForPrimaryRevision(waitCtx, primaryRev); err != nil {
		var actErr *model.ActivationError
		if errors.As(err, &actErr) {
			if pendingLocal {
				fail(w, http.StatusInternalServerError, fmt.Sprintf("%s %s saved on the Primary, but could not be activated on this Node (local per-Node settings were not saved): %s", savedLabel, verb, actErr.Error()))
			} else {
				fail(w, http.StatusInternalServerError, fmt.Sprintf("%s %s saved on the Primary, but could not be activated on this Node: %s", savedLabel, verb, actErr.Error()))
			}
			return 0, false
		}
		if pendingLocal {
			fail(w, http.StatusGatewayTimeout, fmt.Sprintf("%s %s saved on the Primary, but replication back to this Secondary timed out and local per-Node settings were not saved", savedLabel, verb))
		} else {
			fail(w, http.StatusGatewayTimeout, fmt.Sprintf("%s %s saved on the Primary, but replication back to this Secondary timed out", savedLabel, verb))
		}
		return 0, false
	}
	_, localRev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		if pendingLocal {
			s.partialLocalFailure(w, savedLabel, err)
		} else {
			s.storeError(w, err)
		}
		return 0, false
	}
	return localRev, true
}

func savedPartLabel(sharedChanged, authChanged bool) string {
	switch {
	case sharedChanged && authChanged:
		return "shared settings and accounts"
	case authChanged:
		return "accounts"
	default:
		return "shared settings"
	}
}

func (s *Server) partialLocalFailure(w http.ResponseWriter, savedLabel string, err error) {
	if errors.Is(err, model.ErrRevisionConflict) {
		fail(w, http.StatusConflict, fmt.Sprintf("%s were saved on the Primary, but local per-Node settings were not saved: %s", savedLabel, err.Error()))
		return
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		body := errorBody{Error: fmt.Sprintf("%s were saved on the Primary, but local per-Node settings were not saved: validation failed", savedLabel)}
		for _, e := range joined.Unwrap() {
			path, msg, _ := strings.Cut(e.Error(), ": ")
			body.Fields = append(body.Fields, fieldError{Path: path, Message: msg})
		}
		reply(w, http.StatusUnprocessableEntity, body)
		return
	}
	s.log.Error("config store", "error", err)
	fail(w, http.StatusInternalServerError, fmt.Sprintf("%s were saved on the Primary, but local per-Node settings were not saved: configuration store error", savedLabel))
}

func writeRawPeerResponse(w http.ResponseWriter, resp model.PeerResponse) {
	if resp.ContentType != "" {
		w.Header().Set("Content-Type", resp.ContentType)
	}
	if resp.ETag != "" {
		w.Header().Set("ETag", resp.ETag)
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(resp.Body)
}

func (s *Server) forwardApplyWrite(w http.ResponseWriter, r *http.Request, method, subPath, contentType string, body []byte, primaryRev int64) {
	extend(w, peerCallWaitTime)
	req := model.PeerRequest{
		Method:      method,
		Path:        subPath,
		Query:       r.URL.RawQuery,
		ContentType: contentType,
		Scope:       scopeString(who(r).scope),
		Body:        body,
	}
	if primaryRev > 0 {
		req.IfMatch = etag(primaryRev)
	}
	resp, err := s.ctl.CallPeer(r.Context(), req)
	if err != nil {
		s.writePeerCallError(w, err)
		return
	}
	if resp.Status < 200 || resp.Status >= 300 {
		writeRawPeerResponse(w, resp)
		return
	}
	var res model.ApplyResult
	if err := json.Unmarshal(resp.Body, &res); err != nil {
		fail(w, http.StatusBadGateway, "invalid response from Primary")
		return
	}
	var localRev int64
	if r.URL.Query().Get("dry_run") != "1" && res.Changed {
		var synced bool
		localRev, synced = s.waitForReplication(w, r, res.Revision)
		if !synced {
			return
		}
	} else {
		_, localRev, err = s.ctl.Store().Load(r.Context())
		if err != nil {
			s.storeError(w, err)
			return
		}
	}
	res.Revision = localRev
	res.Changes = list(res.Changes)
	w.Header().Set("ETag", etag(res.Revision))
	ok(w, res)
}

func (s *Server) forwardRuleAction(w http.ResponseWriter, r *http.Request, action string) {
	if isPeerCall(r) {
		fail(w, http.StatusConflict, "replicated settings must be edited on the Primary")
		return
	}
	body, read := readBody(w, r, "application/json", "application/merge-patch+json")
	if !read {
		return
	}
	pair := s.ctl.PairStatus()
	if pair.Peer == nil || !pair.Peer.Reachable {
		failPeerUnreachable(w, "The Primary is unreachable; shared settings can only be changed when the Primary is online.")
		return
	}
	s.forwardApplyWrite(w, r, r.Method, "/rules/"+action, r.Header.Get("Content-Type"), body, 0)
}

func (s *Server) fetchPrimaryConfig(w http.ResponseWriter, r *http.Request, localRev, primaryRev int64) (*model.Config, bool) {
	extend(w, peerCallWaitTime)
	getResp, err := s.ctl.CallPeer(r.Context(), model.PeerRequest{
		Method: http.MethodGet,
		Path:   "/config",
		Scope:  "read",
	})
	if err != nil {
		s.writePeerCallError(w, err)
		return nil, false
	}
	if getResp.Status != http.StatusOK {
		writeRawPeerResponse(w, getResp)
		return nil, false
	}
	var priReply configReply
	if err := json.Unmarshal(getResp.Body, &priReply); err != nil || priReply.Config == nil {
		fail(w, http.StatusBadGateway, "invalid config response from Primary")
		return nil, false
	}
	if priReply.Revision != primaryRev {
		s.storeError(w, model.ErrRevisionConflict)
		return nil, false
	}
	if !s.verifyRevisionUnchanged(w, r, localRev, primaryRev) {
		return nil, false
	}
	return priReply.Config, true
}

func (s *Server) forwardSection(w http.ResponseWriter, r *http.Request, section string, body []byte) {
	localCfg, localRev, primaryRev, ready := s.prepareForwardRevision(w, r, true)
	if !ready {
		return
	}
	// Decode against a redacted clone of Secondary's current config so merge-patch
	// leaves untouched secrets as <redacted> rather than Secondary vault ciphertexts.
	localNext := localCfg.Redacted()
	target := reflect.ValueOf(sections[section](localNext))
	decodedBody := body
	if r.Method == http.MethodPatch {
		var patch, current any
		if err := json.Unmarshal(body, &patch); err != nil {
			fail(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		raw, err := json.Marshal(target.Interface())
		if err == nil {
			err = json.Unmarshal(raw, &current)
		}
		if err == nil {
			decodedBody, err = json.Marshal(mergePatch(current, patch))
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, "cannot merge patch")
			return
		}
	}
	value := reflect.New(target.Elem().Type())
	if err := strict(decodedBody, value.Interface()); err != nil {
		fail(w, http.StatusBadRequest, "invalid request: "+scrub(err.Error()))
		return
	}
	target.Elem().Set(value.Elem())

	if section == "protections" {
		var unknown []fieldError
		for i, id := range localNext.Protections.Enabled {
			if _, known := catalog.ProtectionByID(id); !known && !slices.Contains(localCfg.Protections.Enabled, id) {
				unknown = append(unknown, fieldError{Path: fmt.Sprintf("protections.enabled[%d]", i), Message: "unknown Protection"})
			}
		}
		if len(unknown) != 0 {
			reply(w, http.StatusUnprocessableEntity, errorBody{Error: "validation failed", Fields: unknown})
			return
		}
	}

	localNorm := store.Normalize(localCfg)
	nextNorm := store.Normalize(localNext)
	if !sectionChanged(localNorm, nextNorm, s.opts.Vault, section) {
		res := model.ApplyResult{Revision: localRev, Changed: false, Changes: []string{}}
		w.Header().Set("ETag", etag(localRev))
		ok(w, res)
		return
	}

	switch section {
	case "views", "zones", "blocklists", "rules", "vpn":
		priCfg, fetched := s.fetchPrimaryConfig(w, r, localRev, primaryRev)
		if !fetched {
			return
		}
		localListeners := listenerSet(localNorm.Listeners)
		visibleViews := visibleViewSet(priCfg.Views, localListeners)
		var mergedBody []byte
		var err error
		switch section {
		case "views":
			merged, merr := mergeViews(priCfg.Views, localNorm.Views, nextNorm.Views, localListeners)
			if merr != nil {
				fail(w, http.StatusConflict, merr.Error())
				return
			}
			mergedBody, err = json.Marshal(merged)
		case "zones":
			merged, merr := mergeZones(priCfg.Zones, localNorm.Zones, nextNorm.Zones, visibleViews)
			if merr != nil {
				fail(w, http.StatusConflict, merr.Error())
				return
			}
			mergedBody, err = json.Marshal(merged)
		case "blocklists":
			merged, merr := mergeBlocklists(priCfg.Blocklists, localNorm.Blocklists, nextNorm.Blocklists, visibleViews)
			if merr != nil {
				fail(w, http.StatusConflict, merr.Error())
				return
			}
			mergedBody, err = json.Marshal(merged)
		case "rules":
			merged, merr := mergeRules(priCfg.Rules, localNorm.Rules, nextNorm.Rules, visibleViews)
			if merr != nil {
				fail(w, http.StatusConflict, merr.Error())
				return
			}
			mergedBody, err = json.Marshal(merged)
		case "vpn":
			merged, merr := mergeVPN(priCfg.VPN, localNorm.VPN, nextNorm.VPN, s.opts.Vault)
			if merr != nil {
				fail(w, http.StatusUnprocessableEntity, merr.Error())
				return
			}
			mergedBody, err = marshalPlaintextVPNJSON(merged)
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, "cannot prepare section for Primary")
			return
		}
		s.forwardApplyWrite(w, r, http.MethodPut, "/config/"+section, "application/json", mergedBody, primaryRev)
	default:
		if !s.verifyRevisionUnchanged(w, r, localRev, primaryRev) {
			return
		}
		s.forwardApplyWrite(w, r, r.Method, "/config/"+section, r.Header.Get("Content-Type"), body, primaryRev)
	}
}

func (s *Server) forwardRecords(w http.ResponseWriter, r *http.Request) {
	var records []model.RecordConfig
	if !decode(w, r, &records) {
		return
	}
	idx, idxErr := strconv.Atoi(r.PathValue("index"))
	localCfg, localRev, primaryRev, ready := s.prepareForwardRevision(w, r, true)
	if !ready {
		return
	}
	if idxErr != nil || idx < 0 || idx >= len(localCfg.Zones) {
		fail(w, http.StatusNotFound, "no such zone")
		return
	}
	localZone := localCfg.Zones[idx]
	if reflect.DeepEqual(normalizeRecords(localZone.Records), normalizeRecords(records)) {
		w.Header().Set("ETag", etag(localRev))
		ok(w, model.ApplyResult{Revision: localRev, Changed: false, Changes: []string{}})
		return
	}
	priCfg, fetched := s.fetchPrimaryConfig(w, r, localRev, primaryRev)
	if !fetched {
		return
	}
	priIdx, visibleViews, err := resolvePrimaryZone(priCfg, localCfg, localZone)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	mergedRecs, err := mergeZoneRecords(priCfg.Zones[priIdx].Records, localZone.Records, records, visibleViews)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	mergedBody, err := json.Marshal(mergedRecs)
	if err != nil {
		fail(w, http.StatusInternalServerError, "cannot prepare zone records for Primary")
		return
	}
	s.forwardApplyWrite(w, r, http.MethodPut, fmt.Sprintf("/config/zones/%d/records", priIdx), "application/json", mergedBody, primaryRev)
}

func (s *Server) forwardImport(w http.ResponseWriter, r *http.Request) {
	body, read := readBody(w, r, "application/json", "application/merge-patch+json")
	if !read {
		return
	}
	_, _, primaryRev, ready := s.prepareForwardRevision(w, r, true)
	if !ready {
		return
	}
	extend(w, peerCallWaitTime)
	resp, err := s.ctl.CallPeer(r.Context(), model.PeerRequest{
		Method:      http.MethodPost,
		Path:        "/wireguard/import",
		Query:       r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
		IfMatch:     etag(primaryRev),
		Scope:       scopeString(who(r).scope),
		Body:        body,
	})
	if err != nil {
		s.writePeerCallError(w, err)
		return
	}
	if resp.Status < 200 || resp.Status >= 300 {
		writeRawPeerResponse(w, resp)
		return
	}
	var out struct {
		Revision int64                  `json:"revision"`
		Profile  model.WireGuardProfile `json:"profile"`
		Warnings []string               `json:"warnings"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		fail(w, http.StatusBadGateway, "invalid response from Primary")
		return
	}
	localRev, synced := s.waitForReplication(w, r, out.Revision)
	if !synced {
		return
	}
	out.Revision = localRev
	out.Warnings = list(out.Warnings)
	w.Header().Set("ETag", etag(localRev))
	ok(w, out)
}

// forwardConfigApply splits a full YAML config apply on a Secondary:
// changed replicated sections are merged onto the Primary's config and
// forwarded (and waited on to replicate back), while per-Node sections are
// applied locally. Unchanged sections are never written.
func (s *Server) forwardConfigApply(w http.ResponseWriter, r *http.Request, next *model.Config) {
	if isPeerCall(r) {
		fail(w, http.StatusConflict, "replicated settings must be edited on the Primary")
		return
	}
	want := ifMatch(r)
	if want < 0 {
		fail(w, http.StatusBadRequest, "malformed If-Match")
		return
	}
	localCfg, localRev, primaryRev, err := s.ctl.SyncedConfig(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if want > 0 && want != localRev {
		s.storeError(w, model.ErrRevisionConflict)
		return
	}

	localNorm := store.Normalize(localCfg)
	next.Auth.PreserveOmitted(localNorm.Auth)
	nextNorm := store.Normalize(next)

	// Step 1: determine exactly which per-Node and shared sections changed, and
	// validate per-Node and auth changes locally before modifying the Primary.
	listenersChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "listeners")
	telemetryChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "telemetry")
	tlsChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "tls")
	haChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "ha")
	localPerNodeChanged := listenersChanged || telemetryChanged || tlsChanged || haChanged
	authChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "auth")

	sharedChanged := false
	viewsChanged := sectionChanged(localNorm, nextNorm, s.opts.Vault, "views")
	for sec := range replicatedSections {
		if sectionChanged(localNorm, nextNorm, s.opts.Vault, sec) {
			sharedChanged = true
			break
		}
	}

	if tlsChanged && strings.Contains(next.TLS.CertPEM, "PRIVATE KEY") {
		reply(w, http.StatusUnprocessableEntity, errorBody{Error: "validation failed", Fields: []fieldError{
			{Path: "tls.cert_pem", Message: "contains a private key; put it in the key field"},
		}})
		return
	}
	if who(r).scope < scopeAdmin {
		if sectionChanged(localNorm, nextNorm, s.opts.Vault, "dnssec") {
			fail(w, http.StatusForbidden, dnssecAdminRequired)
			return
		}
		if haChanged || tlsChanged || (!localNorm.Telemetry.PersistQueries && nextNorm.Telemetry.PersistQueries) {
			fail(w, http.StatusForbidden, "changing authentication, HA or TLS, or enabling query persistence needs admin scope")
			return
		}
	}

	var localDry model.ApplyResult
	if localPerNodeChanged || authChanged {
		localProbe := localCfg.Clone()
		if listenersChanged {
			localProbe.Listeners = next.Listeners
			if viewsChanged {
				localProbe.Views = next.Views
			}
		}
		if telemetryChanged {
			localProbe.Telemetry = next.Telemetry
		}
		if tlsChanged {
			localProbe.TLS = next.TLS
		}
		if haChanged {
			localProbe.HA = next.HA
		}
		if authChanged {
			localProbe.Auth = next.Auth
		}
		localDry, err = s.ctl.Store().Apply(r.Context(), localProbe, model.ApplyOptions{ExpectedRevision: localRev, DryRun: true})
		if err != nil {
			s.storeError(w, err)
			return
		}
	}
	if slices.ContainsFunc(localDry.Changes, model.IsAuthChange) {
		if who(r).scope < scopeAdmin {
			fail(w, http.StatusForbidden, "changing authentication needs admin scope")
			return
		}
		if err := s.checkAuthAdmission(r, localNorm.Auth, nextNorm.Auth); err != nil {
			s.storeError(w, err)
			return
		}
	}
	var perNodeDryChanges []string
	for _, change := range localDry.Changes {
		if !model.IsAuthChange(change) && !strings.HasPrefix(change, "views[") && change != "views: reordered" {
			perNodeDryChanges = append(perNodeDryChanges, change)
		}
	}

	// If no shared sections (or accounts) changed, never touch the Primary.
	if !sharedChanged && !authChanged {
		if r.URL.Query().Get("dry_run") == "1" || !localPerNodeChanged {
			changes := list(perNodeDryChanges)
			w.Header().Set("ETag", etag(localRev))
			ok(w, model.ApplyResult{Revision: localRev, Changed: len(changes) > 0, Changes: changes})
			return
		}
		localNext := localCfg.Clone()
		if listenersChanged {
			localNext.Listeners = next.Listeners
		}
		if telemetryChanged {
			localNext.Telemetry = next.Telemetry
		}
		if tlsChanged {
			localNext.TLS = next.TLS
		}
		if haChanged {
			localNext.HA = next.HA
		}
		res, err := s.ctl.Store().Apply(r.Context(), localNext, model.ApplyOptions{ExpectedRevision: localRev})
		if err != nil {
			s.storeError(w, err)
			return
		}
		res.Changes = list(res.Changes)
		w.Header().Set("ETag", etag(res.Revision))
		ok(w, res)
		return
	}

	// Step 2: verify Primary reachability/revision consistency, fetch Primary's
	// config, merge ONLY changed shared + auth sections, and commit them
	// together on the Primary in one atomic step.
	pair := s.ctl.PairStatus()
	if pair.Peer == nil || !pair.Peer.Reachable {
		failPeerUnreachable(w, "The Primary is unreachable; shared settings can only be changed when the Primary is online.")
		return
	}
	if primaryRev <= 0 || pair.Peer.Summary.Revision > primaryRev {
		s.storeError(w, model.ErrRevisionConflict)
		return
	}
	if !s.verifyRevisionUnchanged(w, r, localRev, primaryRev) {
		return
	}
	priCfg, fetched := s.fetchPrimaryConfig(w, r, localRev, primaryRev)
	if !fetched {
		return
	}

	priNext, mergedShared, mergedAuth, conflictErr, prepErr := mergeSharedForPrimary(priCfg, localCfg, next, s.opts.Vault)
	if conflictErr != nil {
		fail(w, http.StatusConflict, conflictErr.Error())
		return
	}
	if prepErr != nil {
		fail(w, http.StatusUnprocessableEntity, prepErr.Error())
		return
	}
	if !s.verifyRevisionUnchanged(w, r, localRev, primaryRev) {
		return
	}

	dryRun := r.URL.Query().Get("dry_run") == "1"
	priYAML, err := store.ExportPlaintextYAML(priNext)
	if err != nil {
		fail(w, http.StatusInternalServerError, "cannot prepare config for Primary")
		return
	}
	defer clear(priYAML)

	extend(w, peerCallWaitTime)
	kind, realm := callerAuth(r)
	priRes, err := s.ctl.ForwardSharedApply(r.Context(), model.SharedApplyRequest{
		ExpectedRevision: primaryRev,
		DryRun:           dryRun,
		Scope:            scopeString(who(r).scope),
		AuthPresent:      mergedAuth,
		AuthKind:         kind,
		AuthRealm:        realm,
		YAML:             priYAML,
	})
	if err != nil {
		if errors.Is(err, model.ErrPeerUnreachable) {
			failPeerUnreachable(w, "The Primary is unreachable; shared settings can only be changed when the Primary is online.")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			fail(w, http.StatusGatewayTimeout, "Peer call timed out")
			return
		}
		s.storeError(w, err)
		return
	}

	if dryRun {
		changes := list(slices.Concat(priRes.Changes, perNodeDryChanges))
		w.Header().Set("ETag", etag(localRev))
		ok(w, model.ApplyResult{Revision: localRev, Changed: len(changes) > 0, Changes: changes})
		return
	}

	savedLabel := savedPartLabel(mergedShared, mergedAuth)
	if priRes.Changed {
		if _, synced := s.waitForReplicationWithContext(w, r, priRes.Revision, savedLabel, localPerNodeChanged); !synced {
			return
		}
	}

	// Step 3: apply ONLY the per-Node sections this request changed, rejecting
	// with 409 if any of those sections changed concurrently while waiting.
	var localChanges []string
	if localPerNodeChanged {
		for attempt := 0; ; attempt++ {
			curCfg, curRev, err := s.ctl.Store().Load(r.Context())
			if err != nil {
				s.partialLocalFailure(w, savedLabel, err)
				return
			}
			curNorm := store.Normalize(curCfg)
			var conflicted []string
			if listenersChanged && sectionChanged(localNorm, curNorm, s.opts.Vault, "listeners") {
				conflicted = append(conflicted, "listeners")
			}
			if telemetryChanged && sectionChanged(localNorm, curNorm, s.opts.Vault, "telemetry") {
				conflicted = append(conflicted, "telemetry")
			}
			if tlsChanged && sectionChanged(localNorm, curNorm, s.opts.Vault, "tls") {
				conflicted = append(conflicted, "tls")
			}
			if haChanged && sectionChanged(localNorm, curNorm, s.opts.Vault, "ha") {
				conflicted = append(conflicted, "ha")
			}
			if len(conflicted) > 0 {
				fail(w, http.StatusConflict, fmt.Sprintf(
					"%s were saved on the Primary, but local per-Node settings (%s) were not saved because they were changed concurrently",
					savedLabel, strings.Join(conflicted, ", "),
				))
				return
			}
			localNext := curCfg.Clone()
			if listenersChanged {
				localNext.Listeners = next.Listeners
			}
			if telemetryChanged {
				localNext.Telemetry = next.Telemetry
			}
			if tlsChanged {
				localNext.TLS = next.TLS
			}
			if haChanged {
				localNext.HA = next.HA
			}
			res, err := s.ctl.Store().Apply(r.Context(), localNext, model.ApplyOptions{ExpectedRevision: curRev})
			if err != nil {
				if attempt < 3 && errors.Is(err, model.ErrRevisionConflict) {
					continue
				}
				s.partialLocalFailure(w, savedLabel, err)
				return
			}
			localChanges = res.Changes
			break
		}
	}

	_, finalRev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	changes := list(slices.Concat(priRes.Changes, localChanges))
	w.Header().Set("ETag", etag(finalRev))
	ok(w, model.ApplyResult{Revision: finalRev, Changed: len(changes) > 0, Changes: changes})
}
