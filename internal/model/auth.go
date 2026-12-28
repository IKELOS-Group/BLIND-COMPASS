package model

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	AADOIDCClientSecret = "oidc-client-secret"
	AADSCIMToken        = "scim-bearer-token"
	AuthVersion         = 1
	SCIMOutboxLimit     = 256
	OIDCRevocationTTL   = 12 * time.Hour
)

type RealmConfig struct {
	ID            string   `yaml:"id" json:"id"`
	Name          string   `yaml:"name,omitempty" json:"name"`
	Enabled       bool     `yaml:"enabled,omitempty" json:"enabled"`
	Issuer        string   `yaml:"issuer" json:"issuer"`
	Address       string   `yaml:"address,omitempty" json:"address"`
	CAPEM         string   `yaml:"ca_pem,omitempty" json:"ca_pem"`
	ClientID      string   `yaml:"client_id" json:"client_id"`
	ClientSecret  Secret   `yaml:"client_secret,omitempty" json:"client_secret"`
	Scopes        []string `yaml:"scopes,omitempty" json:"scopes"`
	UsernameClaim string   `yaml:"username_claim,omitempty" json:"username_claim"`
	GroupsClaim   string   `yaml:"groups_claim,omitempty" json:"groups_claim"`
	AllowedGroups []string `yaml:"allowed_groups,omitempty" json:"allowed_groups"`
	SCIMEnabled   bool     `yaml:"scim_enabled,omitempty" json:"scim_enabled"`
	SCIMToken     Secret   `yaml:"scim_token,omitempty" json:"scim_token"`
}

type AuthPresence struct {
	LocalDisabled bool
	Users         bool
	Realms        bool
}

// IsZero allows YAML to omit unconfigured auth from imports.
func (a AuthConfig) IsZero() bool {
	return !a.ExportExplicit && !a.LocalDisabled && len(a.Users) == 0 && len(a.Realms) == 0
}

var realmID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func ValidRealmID(id string) bool { return realmID.MatchString(id) }

func (a AuthConfig) Realm(id string) (RealmConfig, bool) {
	for _, r := range a.Realms {
		if r.ID == id {
			return r, true
		}
	}
	return RealmConfig{}, false
}

func (a AuthConfig) HasEnabledRealm() bool {
	return slices.ContainsFunc(a.Realms, func(r RealmConfig) bool { return r.Enabled })
}

func (a AuthConfig) SetupRequired() bool {
	return len(a.Users) == 0 && !a.HasEnabledRealm()
}

func (a *AuthConfig) PreserveOmitted(cur AuthConfig) {
	if !a.Presence.LocalDisabled {
		a.LocalDisabled = cur.LocalDisabled
	}
	if !a.Presence.Users && len(a.Users) == 0 {
		a.Users = cur.Users
	}
	if !a.Presence.Realms && len(a.Realms) == 0 {
		a.Realms = cur.Realms
	}
}

func IsAuthChange(change string) bool {
	return change == "auth" || strings.HasPrefix(change, "auth.") || strings.HasPrefix(change, "auth:")
}

var ErrAuthAdmission = errors.New("authentication change denied")

// CheckAuthAdmission is used at the HTTP and authenticated HA boundaries.
func CheckAuthAdmission(cur, next AuthConfig, kind, realm string, paired bool, peer *PairPeer, hasAccess func(RealmConfig) bool) error {
	deny := func(message string) error { return fmt.Errorf("%w: %s", ErrAuthAdmission, message) }
	if (next.LocalDisabled || len(next.Users) == 0) && !next.HasEnabledRealm() {
		return deny("at least one sign-in method must be available")
	}
	if !cur.LocalDisabled && next.LocalDisabled {
		r, ok := next.Realm(realm)
		if kind != "oidc" || !ok || !r.Enabled {
			return deny("disabling local sign-in requires a session in an enabled OIDC realm")
		}
		if paired && (peer == nil || !peer.Reachable || peer.Summary.AuthVersion < AuthVersion) {
			return deny("disabling local sign-in requires a reachable Peer with OIDC support")
		}
	}
	if next.LocalDisabled && !slices.ContainsFunc(next.Realms, func(r RealmConfig) bool {
		return r.Enabled && (!r.SCIMEnabled || hasAccess(r))
	}) {
		return deny("at least one enabled realm must have a provisioned user in an allowed group")
	}
	return nil
}

type SCIMUser struct {
	ID          string    `json:"id"`
	Realm       string    `json:"realm"`
	ExternalID  string    `json:"externalId,omitempty"`
	UserName    string    `json:"userName"`
	DisplayName string    `json:"displayName,omitempty"`
	Active      bool      `json:"active"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type SCIMGroup struct {
	ID          string    `json:"id"`
	Realm       string    `json:"realm"`
	ExternalID  string    `json:"externalId,omitempty"`
	DisplayName string    `json:"displayName"`
	Members     []string  `json:"members"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type OIDCRevocation struct {
	Realm     string    `json:"realm"`
	Sub       string    `json:"sub,omitempty"`
	SID       string    `json:"sid,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type SCIMSnapshot struct {
	Revision    int64                `json:"revision"`
	Users       []SCIMUser           `json:"users"`
	Groups      []SCIMGroup          `json:"groups"`
	Revocations []OIDCRevocation     `json:"revocations"`
	LogoutIDs   map[string]time.Time `json:"logout_ids,omitempty"`
}

// GroupKey canonicalizes a group name across OIDC claim slugs and SCIM display
// names (for example "home_admins", "home-admins", and "home Admins") by
// lower-casing and collapsing runs of whitespace, hyphens, and underscores to "_".
func GroupKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	inSep := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '-' || c == '_' {
			if !inSep {
				b.WriteByte('_')
				inSep = true
			}
			continue
		}
		inSep = false
		b.WriteByte(c)
	}
	return b.String()
}

func GroupNameMatches(a, b string) bool {
	ka, kb := GroupKey(a), GroupKey(b)
	return ka != "" && ka == kb
}

func (r RealmConfig) AllowsGroup(g SCIMGroup) bool {
	return slices.ContainsFunc(r.AllowedGroups, func(allowed string) bool {
		return GroupNameMatches(g.DisplayName, allowed) ||
			(g.ExternalID != "" && strings.TrimSpace(allowed) == g.ExternalID)
	})
}

var (
	ErrSCIMNotFound = errors.New("resource not found")
	ErrSCIMConflict = errors.New("resource already exists")
	ErrSCIMMember   = errors.New("unknown group member")
	ErrSCIMLimit    = errors.New("SCIM directory capacity exceeded")
)

type SCIMStore interface {
	SCIMRevision() int64
	WatchSCIM() (<-chan int64, func())
	SCIMSnapshot() SCIMSnapshot
	ApplySCIMSnapshot(context.Context, SCIMSnapshot) error
	CheckSCIMAccess(realm, sub string, allowedGroups []string) (userName string, ok bool)
	HasSCIMAccess(realm RealmConfig) bool
	IsOIDCRevoked(realm, sub, sid string, sessionCreated time.Time) bool
	SaveSCIMUser(context.Context, SCIMUser) (SCIMUser, bool, error)
	SaveSCIMGroup(context.Context, SCIMGroup) (SCIMGroup, bool, error)
	DeleteSCIMResource(ctx context.Context, realm, collection, id string) error
	ClearSCIM(ctx context.Context, realm string) error
	RevokeOIDC(context.Context, OIDCRevocation) error
	RecordOIDCLogout(context.Context, string, OIDCRevocation) (bool, error)
	OIDCLogoutSeen(string) bool
	RevokeOIDCLocal(OIDCRevocation)
}
