package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"blind-compass/internal/catalog"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

// sections maps the API section names to fields of a config. Auth is absent on
// purpose: users change only through the auth endpoints or a full apply.
var sections = map[string]func(*model.Config) any{
	"site":              func(c *model.Config) any { return &c.Site },
	"listeners":         func(c *model.Config) any { return &c.Listeners },
	"views":             func(c *model.Config) any { return &c.Views },
	"zones":             func(c *model.Config) any { return &c.Zones },
	"reverse_resolvers": func(c *model.Config) any { return &c.ReverseResolvers },
	"blocklists":        func(c *model.Config) any { return &c.Blocklists },
	"rules":             func(c *model.Config) any { return &c.Rules },
	"blocking":          func(c *model.Config) any { return &c.Blocking },
	"protections":       func(c *model.Config) any { return &c.Protections },
	"vpn":               func(c *model.Config) any { return &c.VPN },
	"upstream":          func(c *model.Config) any { return &c.Upstream },
	"cache":             func(c *model.Config) any { return &c.Cache },
	"dnssec":            func(c *model.Config) any { return &c.DNSSEC },
	"archive":           func(c *model.Config) any { return &c.Archive },
	"assistant":         func(c *model.Config) any { return &c.Assistant },
	"telemetry":         func(c *model.Config) any { return &c.Telemetry },
	"tls":               func(c *model.Config) any { return &c.TLS },
	"ha":                func(c *model.Config) any { return &c.HA },
}

const dnssecAdminRequired = "changing DNSSEC settings needs admin scope"

type configReply struct {
	Revision           int64         `json:"revision"`
	Config             *model.Config `json:"config"`
	DNSSECTrustAnchors []string      `json:"dnssec_trust_anchors"`
}

func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	w.Header().Set("ETag", etag(rev))
	redacted := cfg.Redacted()
	redacted.ReverseResolvers = list(redacted.ReverseResolvers)
	anchors := cfg.DNSSEC.TrustAnchors
	if len(anchors) == 0 {
		for _, ds := range dnssec.DefaultTrustAnchors() {
			anchors = append(anchors, ds.String())
		}
	}
	ok(w, configReply{Revision: rev, Config: redacted, DNSSECTrustAnchors: anchors})
}

func (s *Server) handleReverseResolverConfig(w http.ResponseWriter, r *http.Request) {
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	w.Header().Set("ETag", etag(rev))
	ok(w, list(cfg.ReverseResolvers))
}

// requireRevision loads the config for a section write. The client must say
// which revision it edited, so concurrent edits are never silently lost.
func (s *Server) requireRevision(w http.ResponseWriter, r *http.Request) (*model.Config, int64, bool) {
	want := ifMatch(r)
	if want <= 0 {
		fail(w, http.StatusPreconditionRequired, "If-Match with the config revision is required")
		return nil, 0, false
	}
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return nil, 0, false
	}
	if rev != want {
		s.storeError(w, model.ErrRevisionConflict)
		return nil, 0, false
	}
	return cfg.Clone(), rev, true
}

func (s *Server) commit(w http.ResponseWriter, r *http.Request, next *model.Config, rev int64, wasPersisting bool) {
	if strings.Contains(next.TLS.CertPEM, "PRIVATE KEY") {
		reply(w, http.StatusUnprocessableEntity, errorBody{Error: "validation failed", Fields: []fieldError{
			{Path: "tls.cert_pem", Message: "contains a private key; put it in the key field"},
		}})
		return
	}
	opts := model.ApplyOptions{ExpectedRevision: rev, DryRun: r.URL.Query().Get("dry_run") == "1"}
	var res model.ApplyResult
	var err error
	if isPeerCall(r) {
		dry, err := s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev, DryRun: true})
		if err != nil {
			s.storeError(w, err)
			return
		}
		if slices.ContainsFunc(dry.Changes, func(change string) bool {
			return model.IsAuthChange(change) || strings.HasPrefix(change, "ha:")
		}) {
			fail(w, http.StatusForbidden, "HA and authentication settings cannot be changed through /peer")
			return
		}
	}
	if who(r).scope < scopeAdmin {
		// Compare the effective configuration: normalize defaults and resolve
		// redacted credentials before deciding whether the write needs admin.
		res, err = s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev, DryRun: true})
		if err != nil {
			s.storeError(w, err)
			return
		}
		if slices.Contains(res.Changes, "dnssec: updated") {
			fail(w, http.StatusForbidden, dnssecAdminRequired)
			return
		}
		if (!wasPersisting && next.Telemetry.PersistQueries) || slices.ContainsFunc(res.Changes, func(change string) bool {
			return model.IsAuthChange(change) || strings.HasPrefix(change, "ha:") || strings.HasPrefix(change, "tls:")
		}) {
			fail(w, http.StatusForbidden, "changing authentication, HA or TLS, or enabling query persistence needs admin scope")
			return
		}
	}
	if who(r).scope >= scopeAdmin || !opts.DryRun {
		res, err = s.ctl.Store().Apply(r.Context(), next, opts)
		if err != nil {
			s.storeError(w, err)
			return
		}
	}
	res.Changes = list(res.Changes)
	w.Header().Set("ETag", etag(res.Revision))
	ok(w, res)
}

// handleSection serves PUT (replace) and PATCH (JSON merge patch).
func (s *Server) handleSection(w http.ResponseWriter, r *http.Request) {
	section := r.PathValue("section")
	field := sections[section]
	if field == nil {
		fail(w, http.StatusNotFound, "no such config section")
		return
	}
	body, read := readBody(w, r, "application/json", "application/merge-patch+json")
	if !read {
		return
	}
	if s.isSecondary() && replicatedSections[section] {
		s.forwardSection(w, r, section, body)
		return
	}
	cfg, rev, loaded := s.requireRevision(w, r)
	if !loaded {
		return
	}
	target := reflect.ValueOf(field(cfg))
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
			body, err = json.Marshal(mergePatch(current, patch))
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, "cannot merge patch")
			return
		}
	}
	// Decode into a zero value so removed fields do not survive.
	value := reflect.New(target.Elem().Type())
	if err := strict(body, value.Interface()); err != nil {
		fail(w, http.StatusBadRequest, "invalid request: "+scrub(err.Error()))
		return
	}
	wasPersisting, stored := cfg.Telemetry.PersistQueries, cfg.Protections.Enabled
	target.Elem().Set(value.Elem())
	// Only this write is strict: apply, import and replication keep unknown IDs,
	// and a stored one may be written back so that saving does not drop it.
	if r.PathValue("section") == "protections" {
		var unknown []fieldError
		for i, id := range cfg.Protections.Enabled {
			if _, known := catalog.ProtectionByID(id); !known && !slices.Contains(stored, id) {
				unknown = append(unknown, fieldError{Path: fmt.Sprintf("protections.enabled[%d]", i), Message: "unknown Protection"})
			}
		}
		if len(unknown) != 0 {
			reply(w, http.StatusUnprocessableEntity, errorBody{Error: "validation failed", Fields: unknown})
			return
		}
	}
	s.commit(w, r, cfg, rev, wasPersisting)
}

// mergePatch implements RFC 7386.
func mergePatch(current, patch any) any {
	p, isObject := patch.(map[string]any)
	if !isObject {
		return patch
	}
	c, _ := current.(map[string]any)
	if c == nil {
		c = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = mergePatch(c[k], v)
		}
	}
	return c
}

// handleRecords replaces one zone's records; zones are addressed by position
// because split-horizon zones may share a name.
func (s *Server) handleRecords(w http.ResponseWriter, r *http.Request) {
	if s.isSecondary() {
		s.forwardRecords(w, r)
		return
	}
	var records []model.RecordConfig
	if !decode(w, r, &records) {
		return
	}
	cfg, rev, loaded := s.requireRevision(w, r)
	if !loaded {
		return
	}
	i, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || i < 0 || i >= len(cfg.Zones) {
		fail(w, http.StatusNotFound, "no such zone")
		return
	}
	cfg.Zones = slices.Clone(cfg.Zones)
	cfg.Zones[i].Records = records
	s.commit(w, r, cfg, rev, cfg.Telemetry.PersistQueries)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	mode := store.Redacted
	switch r.URL.Query().Get("secrets") {
	case "":
	case "sealed":
		if who(r).scope < scopeAdmin {
			fail(w, http.StatusForbidden, "sealed export needs admin scope")
			return
		}
		mode = store.Sealed
	default:
		fail(w, http.StatusBadRequest, "secrets must be empty or sealed")
		return
	}
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	data, err := store.ExportYAML(cfg, mode)
	if err != nil {
		s.log.Error("config export", "error", err)
		fail(w, http.StatusInternalServerError, "export failed")
		return
	}
	w.Header().Set("ETag", etag(rev))
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="blind-compass.yml"`)
	_, _ = w.Write(data)
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	body, read := readBody(w, r, "application/yaml", "application/x-yaml", "text/yaml")
	if !read {
		return
	}
	next, err := store.ParseYAML(body)
	if err != nil {
		fail(w, http.StatusBadRequest, scrub(err.Error()))
		return
	}
	if s.isSecondary() {
		s.forwardConfigApply(w, r, next)
		return
	}
	want := ifMatch(r)
	if want < 0 {
		fail(w, http.StatusBadRequest, "malformed If-Match")
		return
	}
	defer s.ctl.Store().LockAuthWrite()()
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if want != 0 && want != rev {
		s.storeError(w, model.ErrRevisionConflict)
		return
	}
	next.Auth.PreserveOmitted(cfg.Auth)
	if who(r).scope == scopeAdmin && !isPeerCall(r) {
		normalized := store.Normalize(next)
		if !equalAuth(cfg.Auth, normalized.Auth, s.opts.Vault) {
			if err := s.checkAuthAdmission(r, cfg.Auth, normalized.Auth); err != nil {
				s.storeError(w, err)
				return
			}
		}
	}
	s.commit(w, r, next, rev, cfg.Telemetry.PersistQueries)
}
