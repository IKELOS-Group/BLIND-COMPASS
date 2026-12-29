package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/archive"
	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const (
	maxStreams              = 16
	slowOp                  = 2 * time.Minute
	defaultPausePeerTimeout = 10 * time.Second
)

type routeSpec struct {
	need scope
	h    http.HandlerFunc
}

func (s *Server) routes(ui http.Handler) {
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		ui.ServeHTTP(w, r)
	})
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { fail(w, http.StatusNotFound, "no such endpoint") })
	health := func(w http.ResponseWriter, _ *http.Request) { ok(w, map[string]string{"status": "ok"}) }
	s.mux.HandleFunc("GET /healthz", health)
	s.mux.HandleFunc("GET /api/v1/healthz", health)
	s.mux.HandleFunc("GET /metrics", s.guard(scopeRead, s.handleMetrics))

	s.mux.HandleFunc("GET /api/v1/auth/session", s.handleSession)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	s.mux.HandleFunc("POST /api/v1/auth/restore", s.handleSetupRestore)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/{realm}/start", s.handleOIDCStart)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/{realm}/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /api/v1/auth/oidc/{realm}/backchannel-logout", s.handleOIDCLogout)
	s.mux.HandleFunc("/api/v1/scim/v2/{realm}/{subpath...}", s.handleSCIM)

	peerAllowed := map[string]routeSpec{
		"GET /config":                       {scopeRead, s.handleConfigGet},
		"GET /config/reverse_resolvers":     {scopeApply, s.handleReverseResolverConfig},
		"GET /config/export":                {scopeRead, s.handleExport},
		"POST /config/apply":                {scopeApply, s.handleApply},
		"PUT /config/{section}":             {scopeApply, s.handleSection},
		"PATCH /config/{section}":           {scopeApply, s.handleSection},
		"PUT /config/zones/{index}/records": {scopeApply, s.handleRecords},

		"GET /status":                   {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, s.status()) }},
		"GET /egress":                   {scopeRead, s.handleEgress},
		"POST /egress/rotate":           {scopeApply, s.handleRotate},
		"GET /upstream":                 {scopeRead, s.handleUpstream},
		"POST /upstream/rebenchmark":    {scopeApply, s.handleRebenchmark},
		"GET /lists":                    {scopeRead, s.handleLists},
		"POST /lists/refresh":           {scopeApply, s.handleRefresh},
		"GET /catalog":                  {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, catalog.Get()) }},
		"GET /protections":              {scopeRead, s.handleProtections},
		"GET /protections/{id}/entries": {scopeRead, s.handleProtectionEntries},
		"GET /pauses":                   {scopeRead, s.handlePauses},
		"POST /pauses":                  {scopeApply, s.handlePause},
		"DELETE /pauses":                {scopeApply, s.handleResume},
		"GET /queries":                  {scopeRead, s.handleQueries},
		"GET /archive/status":           {scopeRead, s.handleArchiveStatus},
		"GET /reverse-resolvers":        {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, list(s.ctl.ReverseResolvers())) }},
		"POST /rules/{action}":          {scopeApply, s.handleRuleAction},
		"POST /simulate":                {scopeRead, s.handleSimulate},
		"POST /zones/check":             {scopeRead, s.handleZoneCheck},
		"GET /cache":                    {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, s.ctl.CacheStats()) }},
		"POST /cache/flush":             {scopeApply, s.handleFlush},
		"POST /wireguard/import":        {scopeApply, s.handleImport},
		"GET /events":                   {scopeRead, s.handleEvents},
		"GET /servers":                  {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, list(s.ctl.Servers())) }},
		"POST /servers/preview":         {scopeRead, s.handlePreview},
		"POST /servers/test":            {scopeApply, s.handleServerTest},
		"POST /diagnostics/dnssec":      {scopeApply, s.handleDNSSECTest},
		"POST /trace":                   {scopeApply, s.handleTrace},
		"GET /upstream/history":         {scopeRead, s.handleHistory},
		"GET /mullvad/locations":        {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, list(s.ctl.MullvadLocations())) }},
		"GET /tls":                      {scopeRead, func(w http.ResponseWriter, _ *http.Request) { ok(w, s.ctl.TLSStatus()) }},
		"GET /ha":                       {scopeRead, s.handleHA},
		"GET /diagnostics":              {scopeRead, s.handleDiagnostics},
	}

	localOnly := map[string]routeSpec{
		"POST /auth/logout":      {scopeRead, s.handleLogout},
		"POST /auth/password":    {scopeAdmin, s.handlePassword},
		"GET /tokens":            {scopeAdmin, s.handleTokenList},
		"POST /tokens":           {scopeAdmin, s.handleTokenCreate},
		"DELETE /tokens/{id}":    {scopeAdmin, s.handleTokenDelete},
		"GET /queries/stream":    {scopeRead, s.handleStream},
		"GET /pair":              {scopeRead, s.handlePair},
		"POST /archive/search":   {scopeRead, archiveRead(s, (*archive.Archive).Search)},
		"POST /archive/top":      {scopeRead, archiveRead(s, (*archive.Archive).Top)},
		"POST /archive/new":      {scopeRead, archiveRead(s, (*archive.Archive).NewKeys)},
		"POST /archive/series":   {scopeRead, archiveRead(s, (*archive.Archive).Series)},
		"POST /archive/overview": {scopeRead, archiveRead(s, (*archive.Archive).Overview)},
		"GET /assistant/status":  {scopeRead, s.handleAssistantStatus},
		"POST /assistant/ask":    {scopeRead, s.handleAssistantAsk},
		"POST /assistant/test":   {scopeApply, s.handleAssistantTest},
		"GET /metrics":           {scopeRead, s.handleMetrics},

		"PUT /auth/realms":              {scopeAdmin, s.handleRealms},
		"POST /auth/realms/test":        {scopeAdmin, s.handleRealmTest},
		"GET /auth/realms/{id}/scim":    {scopeAdmin, s.handleSCIMDirectory},
		"DELETE /auth/realms/{id}/scim": {scopeAdmin, s.handleSCIMClear},
		"PUT /auth/local":               {scopeAdmin, s.handleLocalAuth},
		"POST /auth/users":              {scopeAdmin, s.handleUserAdd},
		"DELETE /auth/users/{username}": {scopeAdmin, s.handleUserDelete},

		"GET /onboarding":                  {scopeRead, s.handleOnboardingGet},
		"PUT /onboarding":                  {scopeAdmin, s.handleOnboardingPut},
		"POST /onboarding/verify-vpn":      {scopeApply, s.handleOnboardingVerifyVPN},
		"POST /onboarding/confirm-lan-dns": {scopeAdmin, s.handleOnboardingConfirmLANDNS},
		"POST /onboarding/apply-privacy":   {scopeAdmin, s.handleOnboardingApplyPrivacy},
		"POST /onboarding/verify-device":   {scopeApply, s.handleOnboardingVerifyDevice},
		"GET /support-report":              {scopeAdmin, s.handleSupportReport},
		"GET /backups":                     {scopeAdmin, s.handleBackupsOverview},
		"PUT /backups/schedule":            {scopeAdmin, s.handleBackupSchedule},
		"POST /backups/export":             {scopeAdmin, s.handleBackupExport},
		"POST /backups/create-local":       {scopeAdmin, s.handleBackupCreateLocal},
		"GET /backups/files/{filename}":    {scopeAdmin, s.handleBackupFileDownload},
		"DELETE /backups/files/{filename}": {scopeAdmin, s.handleBackupFileDelete},
		"POST /backups/verify":             {scopeAdmin, s.handleBackupVerify},
		"POST /backups/restore":            {scopeAdmin, s.handleBackupRestore},
	}

	for _, table := range []map[string]routeSpec{peerAllowed, localOnly} {
		for pattern, route := range table {
			method, path, _ := strings.Cut(pattern, " ")
			s.mux.HandleFunc(method+" /api/v1"+path, s.guard(route.need, route.h))
		}
	}
	s.registerPeerRoutes(peerAllowed)
}

func (s *Server) status() model.DaemonStatus {
	st := s.ctl.Status()
	st.Listeners = list(st.Listeners)
	return st
}

func (s *Server) egress() model.EgressStatus {
	st := s.ctl.Egress().Status()
	st.Tunnels = list(st.Tunnels)
	return st
}

func (s *Server) upstream() model.UpstreamStatus {
	st := s.ctl.Upstream().Status()
	st.Routes = list(st.Routes)
	return st
}

func (s *Server) handleEgress(w http.ResponseWriter, _ *http.Request)   { ok(w, s.egress()) }
func (s *Server) handleUpstream(w http.ResponseWriter, _ *http.Request) { ok(w, s.upstream()) }

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	extend(w, slowOp)
	ctx, cancel := context.WithTimeout(r.Context(), slowOp-5*time.Second)
	defer cancel()
	if err := s.ctl.Egress().RotateNow(ctx); err != nil {
		fail(w, http.StatusBadGateway, "rotation failed: "+scrub(err.Error()))
		return
	}
	ok(w, s.egress())
}

func (s *Server) handleRebenchmark(w http.ResponseWriter, r *http.Request) {
	extend(w, slowOp)
	ctx, cancel := context.WithTimeout(r.Context(), slowOp-5*time.Second)
	defer cancel()
	if err := s.ctl.Upstream().Rebenchmark(ctx); err != nil {
		fail(w, http.StatusBadGateway, "benchmark failed: "+scrub(err.Error()))
		return
	}
	ok(w, s.upstream())
}

func (s *Server) handleLists(w http.ResponseWriter, _ *http.Request) {
	ok(w, list(s.ctl.Filter().Lists()))
}

func (s *Server) handleProtections(w http.ResponseWriter, _ *http.Request) {
	st := s.ctl.Filter().Protections()
	st.Protections = list(st.Protections)
	for i := range st.Protections {
		st.Protections[i].Sources = list(st.Protections[i].Sources)
	}
	ok(w, st)
}

func (s *Server) handleProtectionEntries(w http.ResponseWriter, r *http.Request) {
	entries, found := catalog.Entries(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "no embedded list for this Protection")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, entries)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	extend(w, slowOp)
	ctx, cancel := context.WithTimeout(r.Context(), slowOp-5*time.Second)
	defer cancel()
	if err := s.ctl.Filter().Refresh(ctx); err != nil {
		fail(w, http.StatusBadGateway, "refresh failed: "+err.Error())
		return
	}
	s.handleLists(w, r)
}

func (s *Server) handlePauses(w http.ResponseWriter, _ *http.Request) {
	ok(w, list(s.ctl.Filter().Paused()))
}

func validScope(w http.ResponseWriter, sc model.PauseScope) bool {
	if sc.Client != "" {
		if _, err := netip.ParseAddr(sc.Client); err != nil {
			fail(w, http.StatusBadRequest, "client must be an IP address")
			return false
		}
	}
	return true
}

type pauseNodeResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type pauseResponse struct {
	This   pauseNodeResult     `json:"this"`
	Peer   *pauseNodeResult    `json:"peer,omitempty"`
	Pauses []model.PauseStatus `json:"pauses"`
}

func (s *Server) pauseTarget(w http.ResponseWriter, r *http.Request, nodes string) (applyPeer bool, ok bool) {
	switch nodes {
	case "", "both", "this":
	default:
		fail(w, http.StatusBadRequest, `nodes must be "both" or "this"`)
		return false, false
	}
	if isPeerCall(r) {
		return false, true
	}
	mode := s.ctl.HAStatus().Mode
	inPair := mode == model.HAPrimary || mode == model.HASecondary
	if !inPair {
		return false, true
	}
	return nodes != "this", true
}

func (s *Server) callPeerPause(r *http.Request, payload any) *pauseNodeResult {
	body, err := json.Marshal(payload)
	if err != nil {
		return &pauseNodeResult{OK: false, Error: "could not encode Peer pause request"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.PausePeerTimeout)
	defer cancel()
	resp, err := s.ctl.CallPeer(ctx, model.PeerRequest{
		Method:      r.Method,
		Path:        "/pauses",
		ContentType: "application/json",
		Scope:       scopeString(who(r).scope),
		Body:        body,
	})
	if err != nil {
		switch {
		case errors.Is(err, model.ErrPeerUnreachable):
			return &pauseNodeResult{OK: false, Error: "Peer is unreachable"}
		case errors.Is(err, model.ErrPeerBusy):
			return &pauseNodeResult{OK: false, Error: "too many Peer calls in flight"}
		case errors.Is(err, context.DeadlineExceeded):
			return &pauseNodeResult{OK: false, Error: "Peer call timed out"}
		default:
			return &pauseNodeResult{OK: false, Error: "Peer pause request failed"}
		}
	}
	if resp.Status < 200 || resp.Status >= 300 {
		var eb errorBody
		if json.Unmarshal(resp.Body, &eb) == nil && eb.Error != "" {
			return &pauseNodeResult{OK: false, Error: eb.Error}
		}
		return &pauseNodeResult{OK: false, Error: fmt.Sprintf("Peer returned HTTP %d", resp.Status)}
	}
	return &pauseNodeResult{OK: true}
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	var in struct {
		model.PauseScope
		Seconds int    `json:"seconds"`
		Nodes   string `json:"nodes,omitempty"`
	}
	if !decode(w, r, &in) || !validScope(w, in.PauseScope) {
		return
	}
	if in.Seconds <= 0 || in.Seconds > 86400 {
		fail(w, http.StatusBadRequest, "seconds must be 1 to 86400")
		return
	}
	applyPeer, validNodes := s.pauseTarget(w, r, in.Nodes)
	if !validNodes {
		return
	}
	s.ctl.Filter().Pause(in.PauseScope, time.Duration(in.Seconds)*time.Second)
	out := pauseResponse{
		This:   pauseNodeResult{OK: true},
		Pauses: list(s.ctl.Filter().Paused()),
	}
	if applyPeer {
		out.Peer = s.callPeerPause(r, struct {
			model.PauseScope
			Seconds int    `json:"seconds"`
			Nodes   string `json:"nodes"`
		}{PauseScope: in.PauseScope, Seconds: in.Seconds, Nodes: "this"})
	}
	ok(w, out)
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	var in struct {
		model.PauseScope
		Nodes string `json:"nodes,omitempty"`
	}
	if !decode(w, r, &in) || !validScope(w, in.PauseScope) {
		return
	}
	applyPeer, validNodes := s.pauseTarget(w, r, in.Nodes)
	if !validNodes {
		return
	}
	s.ctl.Filter().Resume(in.PauseScope)
	out := pauseResponse{
		This:   pauseNodeResult{OK: true},
		Pauses: list(s.ctl.Filter().Paused()),
	}
	if applyPeer {
		out.Peer = s.callPeerPause(r, struct {
			model.PauseScope
			Nodes string `json:"nodes"`
		}{PauseScope: in.PauseScope, Nodes: "this"})
	}
	ok(w, out)
}

func (s *Server) handleQueries(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 200
	}
	ok(w, list(s.ctl.Queries().Recent(min(limit, 5000))))
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.streams >= maxStreams {
		s.mu.Unlock()
		fail(w, http.StatusServiceUnavailable, "too many live streams")
		return
	}
	s.streams++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.streams--
		s.mu.Unlock()
	}()

	events, unsubscribe := s.ctl.Queries().Subscribe(256)
	defer unsubscribe()
	scim, stopSCIM := s.ctl.Store().WatchSCIM()
	defer stopSCIM()
	config, stopConfig := s.ctl.Store().Watch()
	defer stopConfig()
	sessionChanges := s.watchSessionValidity()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var checked time.Time
	var checkedRevision int64
	authorized := func(force bool) bool {
		now := s.opts.Now()
		revision := s.ctl.Store().SCIMRevision()
		if !force && checkedRevision == revision && now.Sub(checked) < time.Second {
			select {
			case <-sessionChanges:
				sessionChanges = s.watchSessionValidity()
			default:
				return true
			}
		}
		checked, checkedRevision = now, revision
		if r.Header.Get("Authorization") != "" {
			_, found := s.authenticate(r)
			return found
		}
		_, found := s.sessionFor(r, false)
		return found
	}
	if !authorized(true) || !send(": connected\n\n") {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case _, open := <-scim:
			if !open || !authorized(true) {
				return
			}
		case _, open := <-config:
			if !open || !authorized(true) {
				return
			}
		case <-sessionChanges:
			sessionChanges = s.watchSessionValidity()
			if !authorized(true) {
				return
			}
		case <-tick.C:
			if !authorized(true) || !send(": ping\n\n") {
				return
			}
		case e, open := <-events:
			if !open || !authorized(false) {
				return
			}
			data, err := json.Marshal(e)
			if err != nil || !send("data: %s\n\n", data) {
				return
			}
		}
	}
}

// ruleDomain extracts the domain of a plain "||domain^" rule.
func ruleDomain(rule string) (domain string, allow, plain bool) {
	body, allow := strings.CutPrefix(rule, "@@")
	body, ok1 := strings.CutPrefix(body, "||")
	body, ok2 := strings.CutSuffix(body, "^")
	return strings.ToLower(body), allow, ok1 && ok2
}

// handleRuleAction is one-click allow or block: add the rule, drop its opposite.
func (s *Server) handleRuleAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "allow" && action != "block" {
		fail(w, http.StatusNotFound, "no such endpoint")
		return
	}
	if s.isSecondary() {
		s.forwardRuleAction(w, r, action)
		return
	}
	var in struct {
		Domain string   `json:"domain"`
		Views  []string `json:"views,omitempty"`
	}
	if !decode(w, r, &in) {
		return
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
	if _, valid := dns.IsDomainName(domain); !valid || domain == "" || strings.ContainsAny(domain, " \t\r\n|^$*/@,") {
		fail(w, http.StatusBadRequest, "domain is not valid")
		return
	}
	rule := "||" + domain + "^"
	if action == "allow" {
		rule = "@@" + rule
	}
	// Retry: another writer may commit between load and apply.
	for attempt := 0; ; attempt++ {
		cfg, rev, err := s.ctl.Store().Load(r.Context())
		if err != nil {
			s.storeError(w, err)
			return
		}
		next := cfg.Clone()
		next.Rules = []model.RuleConfig{}
		present := false
		for _, old := range cfg.Rules {
			d, allow, plain := ruleDomain(old.Rule)
			if plain && d == domain {
				same := slices.Equal(old.Views, in.Views) || (len(in.Views) == 0 && len(old.Views) == 0)
				if allow != (action == "allow") && (same || len(in.Views) == 0) {
					continue
				}
				present = present || same && allow == (action == "allow")
			}
			next.Rules = append(next.Rules, old)
		}
		if !present {
			next.Rules = append(next.Rules, model.RuleConfig{Rule: rule, Views: in.Views, Comment: "added from query log"})
		}
		res, err := s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev})
		if err != nil {
			if attempt < 3 && errors.Is(err, model.ErrRevisionConflict) {
				continue
			}
			s.storeError(w, err)
			return
		}
		res.Changes = list(res.Changes)
		ok(w, res)
		return
	}
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	var in model.SimulateRequest
	if !decode(w, r, &in) {
		return
	}
	if _, err := netip.ParseAddr(in.Client); err != nil || in.Name == "" {
		fail(w, http.StatusBadRequest, "name and a client IP are required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := s.ctl.Simulate(ctx, in)
	if err != nil {
		fail(w, http.StatusBadRequest, "simulation failed: "+err.Error())
		return
	}
	res.Answer, res.Ns = list(res.Answer), list(res.Ns)
	ok(w, res)
}

func (s *Server) handleZoneCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}
	if !decode(w, r, &in) {
		return
	}
	records, err := s.ctl.CheckZone(in.Name, in.Text)
	out := struct {
		Valid   bool                 `json:"valid"`
		Error   string               `json:"error,omitempty"`
		Records []model.RecordConfig `json:"records"`
	}{Valid: err == nil, Records: list(records)}
	if err != nil {
		out.Error = err.Error()
	}
	ok(w, out)
}

func (s *Server) handleFlush(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	s.ctl.FlushCache(strings.TrimSpace(in.Name))
	ok(w, s.ctl.CacheStats())
}

// handleImport parses a wg-quick file and stores it. The parsed keys go
// straight to Apply and never into a response.
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if s.isSecondary() {
		s.forwardImport(w, r)
		return
	}
	var in struct {
		Text         string `json:"text"`
		Name         string `json:"name"`
		Operator     string `json:"operator"`
		Jurisdiction string `json:"jurisdiction,omitempty"`
	}
	if !decode(w, r, &in) {
		return
	}
	p, warnings, err := s.ctl.ParseWireGuardConf(in.Text)
	if err != nil {
		fail(w, http.StatusBadRequest, "cannot parse WireGuard file: "+scrub(err.Error()))
		return
	}
	if in.Name != "" {
		p.Name = in.Name
	}
	p.Operator, p.Jurisdiction = in.Operator, in.Jurisdiction
	cfg, rev, loaded := s.requireRevision(w, r)
	if !loaded {
		return
	}
	cfg.VPN.Profiles = slices.Clone(cfg.VPN.Profiles)
	if slices.ContainsFunc(cfg.VPN.Profiles, func(q model.WireGuardProfile) bool { return q.Name == p.Name }) {
		fail(w, http.StatusUnprocessableEntity, "a profile with this name already exists")
		return
	}
	cfg.VPN.Profiles = append(cfg.VPN.Profiles, p)
	res, err := s.ctl.Store().Apply(r.Context(), cfg, model.ApplyOptions{ExpectedRevision: rev})
	if err != nil {
		s.storeError(w, err)
		return
	}
	for i := range warnings {
		warnings[i] = scrubSecrets(warnings[i], p)
	}
	p.PrivateKey, p.PresharedKey = p.PrivateKey.Redacted(), p.PresharedKey.Redacted()
	ok(w, struct {
		Revision int64                  `json:"revision"`
		Profile  model.WireGuardProfile `json:"profile"`
		Warnings []string               `json:"warnings"`
	}{res.Revision, p, list(warnings)})
}

func scrubSecrets(msg string, p model.WireGuardProfile) string {
	for _, secret := range []model.Secret{p.PrivateKey, p.PresharedKey} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, string([]byte(secret)), "[removed]")
		}
	}
	return msg
}

func (s *Server) handleHA(w http.ResponseWriter, _ *http.Request) {
	st := s.ctl.HAStatus()
	st.Peers = list(st.Peers)
	ok(w, st)
}

func (s *Server) handlePair(w http.ResponseWriter, _ *http.Request) {
	st := s.ctl.PairStatus()
	st.Self.Summary.ActiveTunnels = list(st.Self.Summary.ActiveTunnels)
	if st.Peer != nil {
		st.Peer.Summary.ActiveTunnels = list(st.Peer.Summary.ActiveTunnels)
	}
	ok(w, st)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	h := s.ctl.Metrics()
	if h == nil {
		fail(w, http.StatusNotFound, "metrics are not available")
		return
	}
	h.ServeHTTP(w, r)
}
