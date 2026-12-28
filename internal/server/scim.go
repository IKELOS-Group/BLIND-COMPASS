package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/oidc"
)

const (
	scimContentType = "application/scim+json"
	scimPathPrefix  = "/api/v1/scim/v2/"
	scimBodyLimit   = 1 << 20
	maxSCIMPageSize = 1000
	// Leave room for base64 and the envelope in the 12 MiB HA frame.
	maxSCIMPageBytes       = 8 << 20
	scimUserSchema         = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimProviderSchema     = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimResourceTypeSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimSchemaSchema       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	scimErrorSchema        = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimListSchema         = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
)

func scimJSON(code int, value any) model.SCIMResponse {
	body, _ := json.Marshal(value)
	return model.SCIMResponse{PeerResponse: model.PeerResponse{Status: code, ContentType: scimContentType, Body: body}}
}

func scimError(code int, detail, scimType string) model.SCIMResponse {
	return scimJSON(code, struct {
		Schemas []string `json:"schemas"`
		Status  string   `json:"status"`
		Detail  string   `json:"detail"`
		Type    string   `json:"scimType,omitempty"`
	}{[]string{scimErrorSchema}, strconv.Itoa(code), detail, scimType})
}

func scimStoreError(err error) model.SCIMResponse {
	switch {
	case errors.Is(err, model.ErrSCIMNotFound):
		return scimError(http.StatusNotFound, err.Error(), "")
	case errors.Is(err, model.ErrSCIMConflict):
		return scimError(http.StatusConflict, err.Error(), "uniqueness")
	case errors.Is(err, model.ErrSCIMMember):
		return scimError(http.StatusBadRequest, err.Error(), "invalidValue")
	case errors.Is(err, model.ErrSCIMLimit):
		return scimError(http.StatusBadRequest, err.Error(), "tooMany")
	case errors.Is(err, model.ErrAuthAdmission):
		return scimError(http.StatusForbidden, err.Error(), "")
	default:
		return scimError(http.StatusServiceUnavailable, "directory unavailable", "")
	}
}

func writeSCIMResponse(w http.ResponseWriter, res model.SCIMResponse) {
	if res.Location != "" {
		w.Header().Set("Location", res.Location)
	}
	w.Header().Set("Content-Type", scimContentType)
	if res.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(res.Status)
	if len(res.Body) > 0 {
		_, _ = w.Write(res.Body)
	}
}

func (s *Server) scimBearerMatches(realm model.RealmConfig, expected string) bool {
	if !realm.Enabled || !realm.SCIMEnabled || expected == "" {
		return false
	}
	secret, err := s.opts.Vault.Open(realm.SCIMToken, model.AADSCIMToken)
	defer clear(secret)
	return err == nil && equal(digest(string(secret)), expected)
}

func (s *Server) handleSCIM(w http.ResponseWriter, r *http.Request) {
	authScheme, bearer, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	var tokenDigest string
	if strings.EqualFold(authScheme, "Bearer") && bearer != "" {
		tokenDigest = digest(bearer)
	}
	realmID := r.PathValue("realm")
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		writeSCIMResponse(w, scimStoreError(err))
		return
	}
	realm, found := cfg.Auth.Realm(realmID)
	if !found || !s.scimBearerMatches(realm, tokenDigest) {
		writeSCIMResponse(w, scimError(http.StatusUnauthorized, "authentication required", ""))
		return
	}
	req := model.SCIMRequest{
		Method: r.Method, Realm: realmID, SubPath: r.PathValue("subpath"),
		Query: r.URL.RawQuery, TokenDigest: tokenDigest,
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mt != scimContentType && mt != "application/json" {
			writeSCIMResponse(w, scimError(http.StatusUnsupportedMediaType, "expected application/scim+json or application/json", ""))
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scimBodyLimit))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeSCIMResponse(w, scimError(http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB", ""))
			} else {
				writeSCIMResponse(w, scimError(http.StatusBadRequest, "invalid request body", "invalidSyntax"))
			}
			return
		}
		req.Body = body
	}
	res := s.scimRequest(w, r, req)
	writeSCIMResponse(w, res)
}

func (s *Server) scimRequest(w http.ResponseWriter, r *http.Request, req model.SCIMRequest) model.SCIMResponse {
	if !s.isSecondary() {
		return s.runSCIM(r.Context(), req)
	}
	extend(w, peerCallWaitTime)
	res, err := s.ctl.ForwardSCIM(r.Context(), req)
	if err != nil {
		return scimError(http.StatusServiceUnavailable, "Primary is unreachable", "")
	}
	if res.Status >= 200 && res.Status < 300 && req.Method != http.MethodGet && req.Method != http.MethodHead {
		changes, stop := s.ctl.Store().WatchSCIM()
		defer stop()
		ctx, cancel := context.WithTimeout(r.Context(), s.opts.ReplicationWait)
		defer cancel()
		for s.ctl.Store().SCIMRevision() < res.Revision {
			select {
			case _, open := <-changes:
				if !open {
					return scimError(http.StatusServiceUnavailable, "directory replication unavailable", "")
				}
			case <-ctx.Done():
				return scimError(http.StatusServiceUnavailable, "Primary committed the change but directory replication has not completed", "")
			}
		}
		s.sweepSessions(r.Context())
	}
	return res
}

// HandleSCIMForward is called only after the HA request envelope is authenticated.
func (s *Server) HandleSCIMForward(ctx context.Context, req model.SCIMRequest) (model.SCIMResponse, error) {
	if req.LogoutToken != "" {
		cfg, _, err := s.ctl.Store().Load(ctx)
		if err != nil {
			return model.SCIMResponse{}, err
		}
		r, ok := cfg.Auth.Realm(req.Realm)
		now := s.opts.Now()
		if !ok || !r.Enabled || req.LogoutID == "" || len(req.LogoutToken) > oidc.MaxTokenSize ||
			req.Sub == "" && req.SID == "" || req.RevokedAt.After(now.Add(time.Minute)) ||
			!req.RevokedAt.Add(model.OIDCRevocationTTL).After(now) {
			return scimError(http.StatusBadRequest, "invalid logout event", ""), nil
		}
		if err := s.acceptLogout(ctx, req, false); err != nil {
			return model.SCIMResponse{}, err
		}
		return model.SCIMResponse{PeerResponse: model.PeerResponse{Status: http.StatusOK}, Revision: s.ctl.Store().SCIMRevision()}, nil
	}
	return s.runSCIM(ctx, req), nil
}

func (s *Server) runSCIM(ctx context.Context, req model.SCIMRequest) model.SCIMResponse {
	if req.Clear {
		return s.clearSCIM(ctx, req.Realm)
	}
	if req.Method == http.MethodPost || req.Method == http.MethodPut || req.Method == http.MethodDelete {
		defer s.ctl.Store().LockAuthWrite()()
	}
	cfg, _, err := s.ctl.Store().Load(ctx)
	if err != nil {
		return scimStoreError(err)
	}
	realm, found := cfg.Auth.Realm(req.Realm)
	if !found || !s.scimBearerMatches(realm, req.TokenDigest) {
		return scimError(http.StatusUnauthorized, "authentication required", "")
	}
	query, err := url.ParseQuery(req.Query)
	if err != nil {
		return scimError(http.StatusBadRequest, "invalid query", "invalidSyntax")
	}
	base := scimPathPrefix + realm.ID
	collection, id, itemPath := strings.Cut(req.SubPath, "/")
	if itemPath && (id == "" || strings.Contains(id, "/")) {
		return scimError(http.StatusNotFound, "resource not found", "")
	}
	var res model.SCIMResponse
	switch collection {
	case "ServiceProviderConfig", "Schemas", "ResourceTypes":
		if itemPath {
			return scimError(http.StatusNotFound, "resource not found", "")
		}
		if req.Method != http.MethodGet {
			return scimError(http.StatusMethodNotAllowed, "method not allowed", "")
		}
		return scimDiscovery(collection, base)
	case "Users", "Groups":
		switch req.Method {
		case http.MethodGet:
			return s.readSCIM(realm.ID, collection, id, base, query)
		case http.MethodPatch:
			return scimError(http.StatusNotImplemented, "PATCH is unsupported", "")
		case http.MethodDelete:
			if id == "" {
				return scimError(http.StatusMethodNotAllowed, "resource ID required", "")
			}
			if err := s.ctl.Store().DeleteSCIMResource(ctx, realm.ID, collection, id); err != nil {
				return scimStoreError(err)
			}
			res.Status = http.StatusNoContent
		case http.MethodPost, http.MethodPut:
			if (req.Method == http.MethodPost) != (id == "") {
				return scimError(http.StatusMethodNotAllowed, "method not allowed", "")
			}
			res = s.writeSCIM(ctx, realm.ID, collection, id, base, req.Body)
		default:
			return scimError(http.StatusMethodNotAllowed, "method not allowed", "")
		}
	default:
		return scimError(http.StatusNotFound, "resource not found", "")
	}
	if res.Status < 300 {
		res.Revision = s.ctl.Store().SCIMRevision()
		s.sweepSessions(ctx)
	}
	return res
}

type scimMeta struct {
	ResourceType string    `json:"resourceType"`
	Location     string    `json:"location"`
	LastModified time.Time `json:"lastModified"`
}

func scimUser(u model.SCIMUser, base string) map[string]any {
	return map[string]any{
		"schemas": []string{scimUserSchema}, "id": u.ID, "externalId": u.ExternalID, "userName": u.UserName,
		"displayName": u.DisplayName, "active": u.Active,
		"meta": scimMeta{"User", base + "/Users/" + u.ID, u.UpdatedAt},
	}
}

type scimMember struct {
	Value string `json:"value"`
	Ref   string `json:"$ref,omitempty"`
}

func scimGroup(g model.SCIMGroup, base string) map[string]any {
	members := make([]scimMember, 0, len(g.Members))
	for _, id := range g.Members {
		members = append(members, scimMember{Value: id, Ref: base + "/Users/" + id})
	}
	return map[string]any{
		"schemas": []string{scimGroupSchema}, "id": g.ID, "externalId": g.ExternalID,
		"displayName": g.DisplayName, "members": members,
		"meta": scimMeta{"Group", base + "/Groups/" + g.ID, g.UpdatedAt},
	}
}

func (s *Server) writeSCIM(ctx context.Context, realm, collection, id, base string, body []byte) model.SCIMResponse {
	var in struct {
		ExternalID  string       `json:"externalId"`
		UserName    string       `json:"userName"`
		DisplayName string       `json:"displayName"`
		Active      *bool        `json:"active"`
		Members     []scimMember `json:"members"`
	}
	if len(body) > scimBodyLimit {
		return scimError(http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB", "")
	}
	if json.Unmarshal(body, &in) != nil {
		return scimError(http.StatusBadRequest, "invalid JSON body", "invalidSyntax")
	}
	in.UserName = strings.TrimSpace(in.UserName)
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	var location string
	var value map[string]any
	var created bool
	if collection == "Users" {
		if in.UserName == "" {
			return scimError(http.StatusBadRequest, "userName is required", "invalidValue")
		}
		u, added, err := s.ctl.Store().SaveSCIMUser(ctx, model.SCIMUser{
			ID: id, Realm: realm, ExternalID: in.ExternalID, UserName: in.UserName,
			DisplayName: in.DisplayName, Active: in.Active == nil || *in.Active,
		})
		if err != nil {
			return scimStoreError(err)
		}
		value, location, created = scimUser(u, base), base+"/Users/"+u.ID, added
	} else {
		if in.DisplayName == "" {
			return scimError(http.StatusBadRequest, "displayName is required", "invalidValue")
		}
		g := model.SCIMGroup{ID: id, Realm: realm, ExternalID: in.ExternalID, DisplayName: in.DisplayName}
		for _, m := range in.Members {
			g.Members = append(g.Members, m.Value)
		}
		g, added, err := s.ctl.Store().SaveSCIMGroup(ctx, g)
		if err != nil {
			return scimStoreError(err)
		}
		value, location, created = scimGroup(g, base), base+"/Groups/"+g.ID, added
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	res := scimJSON(code, value)
	res.Location = location
	return res
}

var scimFilter = regexp.MustCompile(`(?i)^(externalId|userName|displayName)\s+eq\s+("(?:[^"\\]|\\.)*")$`)

func (s *Server) readSCIM(realm, collection, id, base string, query url.Values) model.SCIMResponse {
	snap := s.ctl.Store().SCIMSnapshot()
	match := func(map[string]any) bool { return true }
	if raw := query.Get("filter"); id == "" && raw != "" {
		parts := scimFilter.FindStringSubmatch(strings.TrimSpace(raw))
		var value string
		if parts == nil || json.Unmarshal([]byte(parts[2]), &value) != nil {
			return scimError(http.StatusBadRequest, "unsupported filter", "invalidFilter")
		}
		switch strings.ToLower(parts[1]) {
		case "externalid":
			match = func(v map[string]any) bool { return v["externalId"] == value }
		case "username":
			match = func(v map[string]any) bool {
				username, _ := v["userName"].(string)
				return collection == "Users" && strings.EqualFold(username, value)
			}
		case "displayname":
			match = func(v map[string]any) bool {
				name, _ := v["displayName"].(string)
				return strings.EqualFold(name, value)
			}
		}
	}
	resources := []map[string]any{}
	if collection == "Users" {
		for _, u := range snap.Users {
			if u.Realm == realm && (id == "" || id == u.ID) {
				resources = append(resources, scimUser(u, base))
			}
		}
	} else {
		for _, g := range snap.Groups {
			if g.Realm == realm && (id == "" || id == g.ID) {
				resources = append(resources, scimGroup(g, base))
			}
		}
	}
	if id != "" {
		if len(resources) == 0 {
			return scimError(http.StatusNotFound, "resource not found", "")
		}
		return scimJSON(http.StatusOK, resources[0])
	}
	resources = slices.DeleteFunc(resources, func(v map[string]any) bool { return !match(v) })
	startIndex, count := 1, maxSCIMPageSize
	for _, param := range []struct {
		key   string
		dst   *int
		floor int
	}{{"startIndex", &startIndex, 1}, {"count", &count, 0}} {
		if query.Has(param.key) {
			n, err := strconv.Atoi(query.Get(param.key))
			if err != nil {
				return scimError(http.StatusBadRequest, "invalid pagination parameter", "invalidValue")
			}
			*param.dst = max(param.floor, n)
		}
	}
	start := min(startIndex-1, len(resources))
	end := start + min(count, maxSCIMPageSize, len(resources)-start)
	page := make([]json.RawMessage, 0, end-start)
	size := 0
	for _, resource := range resources[start:end] {
		raw, err := json.Marshal(resource)
		if err != nil {
			return scimStoreError(err)
		}
		size += len(raw) + 1
		if size > maxSCIMPageBytes {
			if len(page) == 0 {
				return scimStoreError(model.ErrSCIMLimit)
			}
			break
		}
		page = append(page, raw)
	}
	return scimList(page, len(resources), startIndex)
}

func scimList[T any](resources []T, total, start int) model.SCIMResponse {
	return scimJSON(http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total,
		"startIndex": start, "itemsPerPage": len(resources), "Resources": resources,
	})
}

func scimDiscovery(collection, base string) model.SCIMResponse {
	switch collection {
	case "ServiceProviderConfig":
		return scimJSON(http.StatusOK, map[string]any{
			"schemas": []string{scimProviderSchema},
			"patch":   map[string]any{"supported": false}, "bulk": map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter":         map[string]any{"supported": true, "maxResults": maxSCIMPageSize},
			"changePassword": map[string]any{"supported": false}, "sort": map[string]any{"supported": false},
			"etag": map[string]any{"supported": false},
			"authenticationSchemes": []map[string]any{{
				"type": "oauthbearertoken", "name": "Bearer Token", "description": "Realm provisioning token",
				"specUri": "https://www.rfc-editor.org/rfc/rfc6750", "primary": true,
			}},
			"meta": map[string]any{"resourceType": collection, "location": base + "/" + collection},
		})
	case "ResourceTypes":
		return scimList([]map[string]any{
			{"schemas": []string{scimResourceTypeSchema}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema},
			{"schemas": []string{scimResourceTypeSchema}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema},
		}, 2, 1)
	default:
		user := []map[string]any{
			scimAttribute("userName", "string", true), scimAttribute("displayName", "string", false), scimAttribute("active", "boolean", false),
		}
		member := scimAttribute("members", "complex", false)
		member["multiValued"] = true
		member["subAttributes"] = []map[string]any{scimAttribute("value", "string", true), scimAttribute("$ref", "reference", false)}
		return scimList([]map[string]any{
			{"schemas": []string{scimSchemaSchema}, "id": scimUserSchema, "name": "User", "attributes": user},
			{"schemas": []string{scimSchemaSchema}, "id": scimGroupSchema, "name": "Group", "attributes": []map[string]any{scimAttribute("displayName", "string", true), member}},
		}, 2, 1)
	}
}

func scimAttribute(name, typ string, required bool) map[string]any {
	return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required,
		"caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none"}
}

func (s *Server) handleSCIMDirectory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	realm, found := cfg.Auth.Realm(id)
	if !found {
		fail(w, http.StatusNotFound, "no such realm")
		return
	}
	type scimUserAdminView struct {
		ID          string    `json:"id"`
		ExternalID  string    `json:"external_id"`
		UserName    string    `json:"user_name"`
		DisplayName string    `json:"display_name"`
		Active      bool      `json:"active"`
		Groups      []string  `json:"groups"`
		UpdatedAt   time.Time `json:"updated_at"`
	}
	type scimGroupAdminView struct {
		ID             string    `json:"id"`
		ExternalID     string    `json:"external_id"`
		DisplayName    string    `json:"display_name"`
		MemberCount    int       `json:"member_count"`
		MatchesAllowed bool      `json:"matches_allowed"`
		UpdatedAt      time.Time `json:"updated_at"`
	}
	snap := s.ctl.Store().SCIMSnapshot()
	groups := []scimGroupAdminView{}
	memberships := make(map[string][]string)
	for _, g := range snap.Groups {
		if g.Realm != id {
			continue
		}
		groups = append(groups, scimGroupAdminView{g.ID, g.ExternalID, g.DisplayName, len(g.Members), realm.AllowsGroup(g), g.UpdatedAt})
		for _, member := range g.Members {
			memberships[member] = append(memberships[member], g.DisplayName)
		}
	}
	users := []scimUserAdminView{}
	for _, u := range snap.Users {
		if u.Realm == id {
			groups := memberships[u.ID]
			if groups == nil {
				groups = []string{}
			}
			users = append(users, scimUserAdminView{u.ID, u.ExternalID, u.UserName, u.DisplayName, u.Active, groups, u.UpdatedAt})
		}
	}
	ok(w, map[string]any{"revision": snap.Revision, "users": users, "groups": groups})
}

func (s *Server) handleSCIMClear(w http.ResponseWriter, r *http.Request) {
	res := s.scimRequest(w, r, model.SCIMRequest{Realm: r.PathValue("id"), Method: http.MethodDelete, Clear: true})
	if res.Status == http.StatusNoContent {
		w.WriteHeader(res.Status)
		return
	}
	var out struct{ Detail string }
	_ = json.Unmarshal(res.Body, &out)
	fail(w, res.Status, out.Detail)
}

func (s *Server) clearSCIM(ctx context.Context, id string) model.SCIMResponse {
	defer s.ctl.Store().LockAuthWrite()()
	cfg, _, err := s.ctl.Store().Load(ctx)
	if err != nil {
		return scimStoreError(err)
	}
	if _, found := cfg.Auth.Realm(id); !found {
		return scimStoreError(model.ErrSCIMNotFound)
	}
	if cfg.Auth.LocalDisabled {
		err := model.CheckAuthAdmission(cfg.Auth, cfg.Auth, "", "", false, nil, func(r model.RealmConfig) bool {
			return r.ID != id && s.ctl.Store().HasSCIMAccess(r)
		})
		if err != nil {
			return scimStoreError(err)
		}
	}
	if err := s.ctl.Store().ClearSCIM(ctx, id); err != nil {
		return scimStoreError(err)
	}
	s.sweepSessions(ctx)
	return model.SCIMResponse{PeerResponse: model.PeerResponse{Status: http.StatusNoContent}, Revision: s.ctl.Store().SCIMRevision()}
}
