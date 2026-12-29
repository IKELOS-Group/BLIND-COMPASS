package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

func secretsEqual(local, next model.Secret, v model.SecretVault, aad string) bool {
	if local == "" && next == "" {
		return true
	}
	if next.IsRedacted() {
		return local != ""
	}
	if local == next {
		return true
	}
	if local == "" || next == "" || v == nil {
		return false
	}
	var a, b []byte
	var err error
	if local.IsSealed() {
		a, err = v.Open(local, aad)
		if err != nil {
			clear(a)
			return false
		}
		defer clear(a)
	} else {
		a = []byte(local)
	}
	if next.IsSealed() {
		b, err = v.Open(next, aad)
		if err != nil {
			clear(b)
			return false
		}
		defer clear(b)
	} else {
		b = []byte(next)
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

func equalVPN(local, next model.VPNConfig, v model.SecretVault) bool {
	if local.Mode != next.Mode ||
		local.MinInterval != next.MinInterval ||
		local.MaxInterval != next.MaxInterval ||
		local.DrainGrace != next.DrainGrace ||
		local.ScatterTunnels != next.ScatterTunnels ||
		len(local.Profiles) != len(next.Profiles) {
		return false
	}
	for i := range local.Profiles {
		a, b := local.Profiles[i], next.Profiles[i]
		if !secretsEqual(a.PrivateKey, b.PrivateKey, v, model.AADWireGuardPrivateKey) ||
			!secretsEqual(a.PresharedKey, b.PresharedKey, v, model.AADWireGuardPSK) {
			return false
		}
		a.PrivateKey, b.PrivateKey = "", ""
		a.PresharedKey, b.PresharedKey = "", ""
		if !reflect.DeepEqual(a, b) {
			return false
		}
	}
	if (local.Mullvad == nil) != (next.Mullvad == nil) {
		return false
	}
	if local.Mullvad != nil {
		a, b := *local.Mullvad, *next.Mullvad
		if !secretsEqual(a.PrivateKey, b.PrivateKey, v, model.AADWireGuardPrivateKey) {
			return false
		}
		a.PrivateKey, b.PrivateKey = "", ""
		if !reflect.DeepEqual(a, b) {
			return false
		}
	}
	return true
}

func equalArchive(local, next model.ArchiveConfig, v model.SecretVault) bool {
	if !secretsEqual(local.WriteUser, next.WriteUser, v, model.AADArchiveWriteUser) ||
		!secretsEqual(local.WritePassword, next.WritePassword, v, model.AADArchiveWritePassword) ||
		!secretsEqual(local.ReadUser, next.ReadUser, v, model.AADArchiveReadUser) ||
		!secretsEqual(local.ReadPassword, next.ReadPassword, v, model.AADArchiveReadPassword) {
		return false
	}
	a, b := local, next
	a.WriteUser, b.WriteUser = "", ""
	a.WritePassword, b.WritePassword = "", ""
	a.ReadUser, b.ReadUser = "", ""
	a.ReadPassword, b.ReadPassword = "", ""
	return a == b
}

func equalAssistant(local, next model.AssistantConfig, v model.SecretVault) bool {
	if !secretsEqual(local.APIKey, next.APIKey, v, model.AADAssistantAPIKey) {
		return false
	}
	a, b := local, next
	a.APIKey, b.APIKey = "", ""
	return a == b
}

func equalTLS(local, next model.TLSConfig, v model.SecretVault) bool {
	if !secretsEqual(local.KeyPEM, next.KeyPEM, v, model.AADTLSKey) {
		return false
	}
	if local.Mode != next.Mode ||
		local.CertPEM != next.CertPEM ||
		local.CertFile != next.CertFile ||
		local.KeyFile != next.KeyFile ||
		local.Tailscale != next.Tailscale ||
		!slices.Equal(local.Domains, next.Domains) {
		return false
	}
	if (local.ACME == nil) != (next.ACME == nil) {
		return false
	}
	if local.ACME != nil {
		a, b := local.ACME, next.ACME
		if a.Email != b.Email || a.DirectoryURL != b.DirectoryURL || a.Provider != b.Provider ||
			len(a.Credentials) != len(b.Credentials) {
			return false
		}
		for k, av := range a.Credentials {
			bv, ok := b.Credentials[k]
			if !ok || !secretsEqual(av, bv, v, model.AADACMEToken) {
				return false
			}
		}
	}
	return true
}

func equalHA(local, next model.HAConfig, v model.SecretVault) bool {
	if !secretsEqual(local.Token, next.Token, v, model.AADHAToken) {
		return false
	}
	a, b := local, next
	a.Token, b.Token = "", ""
	return a == b
}

func equalAuth(local, next model.AuthConfig, v model.SecretVault) bool {
	if local.LocalDisabled != next.LocalDisabled || len(local.Realms) != len(next.Realms) || len(local.Users) != len(next.Users) {
		return false
	}
	for i := range local.Users {
		if local.Users[i].Username != next.Users[i].Username {
			return false
		}
		if !secretsEqual(local.Users[i].PasswordHash, next.Users[i].PasswordHash, v, model.AADPasswordHash) {
			return false
		}
	}
	for i, before := range local.Realms {
		after := next.Realms[i]
		if before.ID != after.ID || !secretsEqual(before.ClientSecret, after.ClientSecret, v, model.AADOIDCClientSecret) ||
			!secretsEqual(before.SCIMToken, after.SCIMToken, v, model.AADSCIMToken) {
			return false
		}
		before.ClientSecret, before.SCIMToken = "", ""
		after.ClientSecret, after.SCIMToken = "", ""
		if !reflect.DeepEqual(before, after) {
			return false
		}
	}
	return true
}

// sectionChanged reports whether section differs between two normalized configs.
func sectionChanged(local, next *model.Config, v model.SecretVault, section string) bool {
	switch section {
	case "site":
		return local.Site != next.Site
	case "listeners":
		return !reflect.DeepEqual(local.Listeners, next.Listeners)
	case "views":
		return !reflect.DeepEqual(local.Views, next.Views)
	case "zones":
		return !reflect.DeepEqual(local.Zones, next.Zones)
	case "reverse_resolvers":
		return !reflect.DeepEqual(local.ReverseResolvers, next.ReverseResolvers)
	case "blocklists":
		return !reflect.DeepEqual(local.Blocklists, next.Blocklists)
	case "rules":
		return !reflect.DeepEqual(local.Rules, next.Rules)
	case "blocking":
		return local.Blocking != next.Blocking
	case "protections":
		return !slices.Equal(local.Protections.Enabled, next.Protections.Enabled)
	case "upstream":
		return !reflect.DeepEqual(local.Upstream, next.Upstream)
	case "cache":
		return local.Cache != next.Cache
	case "dnssec":
		return !reflect.DeepEqual(local.DNSSEC, next.DNSSEC)
	case "vpn":
		return !equalVPN(local.VPN, next.VPN, v)
	case "archive":
		return !equalArchive(local.Archive, next.Archive, v)
	case "assistant":
		return !equalAssistant(local.Assistant, next.Assistant, v)
	case "telemetry":
		return local.Telemetry != next.Telemetry
	case "tls":
		return !equalTLS(local.TLS, next.TLS, v)
	case "ha":
		return !equalHA(local.HA, next.HA, v)
	case "auth":
		return !equalAuth(local.Auth, next.Auth, v)
	default:
		return true
	}
}

// prepareSecretForPrimary converts a secret coming from Secondary input into
// a value the Primary can store: unchanged secrets become <redacted> (keeping
// the Primary's stored secret), while changed secrets sealed with Secondary's
// vault are opened to plaintext for transmission over the sealed HA channel.
func prepareSecretForPrimary(local, next model.Secret, v model.SecretVault, aad string) (model.Secret, error) {
	if next == "" {
		return "", nil
	}
	if next.IsRedacted() {
		return model.RedactedMarker, nil
	}
	if local != "" && secretsEqual(local, next, v, aad) {
		return model.RedactedMarker, nil
	}
	if next.IsSealed() {
		if v == nil {
			return "", errors.New("cannot open sealed secret")
		}
		plain, err := v.Open(next, aad)
		if err != nil {
			clear(plain)
			return "", errors.New("cannot open sealed secret")
		}
		res := model.Secret(plain)
		clear(plain)
		return res, nil
	}
	return next, nil
}

func prepareArchiveForPrimary(local, next model.ArchiveConfig, v model.SecretVault) (model.ArchiveConfig, error) {
	out := next
	var err error
	if out.WriteUser, err = prepareSecretForPrimary(local.WriteUser, next.WriteUser, v, model.AADArchiveWriteUser); err != nil {
		return model.ArchiveConfig{}, err
	}
	if out.WritePassword, err = prepareSecretForPrimary(local.WritePassword, next.WritePassword, v, model.AADArchiveWritePassword); err != nil {
		return model.ArchiveConfig{}, err
	}
	if out.ReadUser, err = prepareSecretForPrimary(local.ReadUser, next.ReadUser, v, model.AADArchiveReadUser); err != nil {
		return model.ArchiveConfig{}, err
	}
	if out.ReadPassword, err = prepareSecretForPrimary(local.ReadPassword, next.ReadPassword, v, model.AADArchiveReadPassword); err != nil {
		return model.ArchiveConfig{}, err
	}
	return out, nil
}

func prepareAssistantForPrimary(local, next model.AssistantConfig, v model.SecretVault) (model.AssistantConfig, error) {
	out := next
	var err error
	if out.APIKey, err = prepareSecretForPrimary(local.APIKey, next.APIKey, v, model.AADAssistantAPIKey); err != nil {
		return model.AssistantConfig{}, err
	}
	return out, nil
}

func prepareAuthForPrimary(local, next model.AuthConfig, v model.SecretVault) (model.AuthConfig, error) {
	stored := make(map[string]model.Secret)
	_ = (&model.Config{Auth: local}).EachSecret(func(path, _ string, value model.Secret) (model.Secret, error) {
		stored[path] = value
		return value, nil
	})
	out := (&model.Config{Auth: next}).Clone()
	err := out.EachSecret(func(path, aad string, value model.Secret) (model.Secret, error) {
		return prepareSecretForPrimary(stored[path], value, v, aad)
	})
	return out.Auth, err
}

// mergeVPN merges an edited VPN section from Secondary onto Primary's VPN config,
// preserving Primary's per-Node interface Addresses when unchanged on Secondary.
func mergeVPN(priVPN, localVPN, nextVPN model.VPNConfig, v model.SecretVault) (model.VPNConfig, error) {
	out := (&model.Config{VPN: nextVPN}).Clone().VPN
	priByName := make(map[string]model.WireGuardProfile, len(priVPN.Profiles))
	for _, p := range priVPN.Profiles {
		priByName[p.Name] = p
	}
	localByName := make(map[string]model.WireGuardProfile, len(localVPN.Profiles))
	for _, p := range localVPN.Profiles {
		localByName[p.Name] = p
	}
	for i := range out.Profiles {
		p := &out.Profiles[i]
		loc, hasLoc := localByName[p.Name]
		pri, hasPri := priByName[p.Name]
		if hasPri && hasLoc && slices.Equal(p.Addresses, loc.Addresses) {
			p.Addresses = slices.Clone(pri.Addresses)
		}
		var err error
		if p.PrivateKey, err = prepareSecretForPrimary(loc.PrivateKey, p.PrivateKey, v, model.AADWireGuardPrivateKey); err != nil {
			return model.VPNConfig{}, err
		}
		if p.PresharedKey, err = prepareSecretForPrimary(loc.PresharedKey, p.PresharedKey, v, model.AADWireGuardPSK); err != nil {
			return model.VPNConfig{}, err
		}
	}
	if out.Mullvad != nil {
		var locKey model.Secret
		if localVPN.Mullvad != nil {
			locKey = localVPN.Mullvad.PrivateKey
			if priVPN.Mullvad != nil && slices.Equal(out.Mullvad.Addresses, localVPN.Mullvad.Addresses) {
				out.Mullvad.Addresses = slices.Clone(priVPN.Mullvad.Addresses)
			}
		}
		var err error
		if out.Mullvad.PrivateKey, err = prepareSecretForPrimary(locKey, out.Mullvad.PrivateKey, v, model.AADWireGuardPrivateKey); err != nil {
			return model.VPNConfig{}, err
		}
	}
	return out, nil
}

// marshalPlaintextVPNJSON encodes VPNConfig as JSON while preserving any
// plaintext secrets (Secret.MarshalJSON otherwise redacts plaintext).
func marshalPlaintextVPNJSON(vpn model.VPNConfig) ([]byte, error) {
	c := (&model.Config{VPN: vpn}).Clone()
	var replacements []string
	err := c.EachSecret(func(path, _ string, s model.Secret) (model.Secret, error) {
		if !s.IsPlaintext() {
			return s, nil
		}
		quoted, err := json.Marshal(string(s))
		if err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		standIn := model.SealedPrefix + rand.Text()
		replacements = append(replacements, `"`+standIn+`"`, string(quoted))
		return model.Secret(standIn), nil
	})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c.VPN)
	if err != nil {
		return nil, err
	}
	if len(replacements) == 0 {
		return raw, nil
	}
	return []byte(strings.NewReplacer(replacements...).Replace(string(raw))), nil
}

// ---- Projection & merge helpers ----

func listenerSet(listeners []model.ListenerConfig) map[string]bool {
	m := make(map[string]bool, len(listeners))
	for _, l := range listeners {
		m[l.Name] = true
	}
	return m
}

func projectScope(scope []string, allowed map[string]bool) (projected []string, visible bool, hidden []string) {
	if len(scope) == 0 {
		return nil, true, nil
	}
	for _, name := range scope {
		if allowed[name] {
			projected = append(projected, name)
		} else {
			hidden = append(hidden, name)
		}
	}
	return projected, len(projected) > 0, hidden
}

func visibleViewSet(priViews []model.ViewConfig, localListeners map[string]bool) map[string]bool {
	views := make(map[string]bool, len(priViews))
	for _, v := range priViews {
		if _, visible, _ := projectScope(v.Listeners, localListeners); visible {
			views[v.Name] = true
		}
	}
	return views
}

func sameStringSet(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	sort.Strings(sa)
	sort.Strings(sb)
	return slices.Equal(sa, sb)
}

func normZoneName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	if name == "" {
		return "."
	}
	return name
}

func normalizeRecords(recs []model.RecordConfig) []model.RecordConfig {
	if len(recs) == 0 {
		return nil
	}
	out := make([]model.RecordConfig, len(recs))
	for i, r := range recs {
		r.Type = strings.ToUpper(r.Type)
		if r.TTL == 0 {
			r.TTL = 300
		}
		if len(r.Views) == 0 {
			r.Views = nil
		} else {
			r.Views = slices.Clone(r.Views)
		}
		out[i] = r
	}
	return out
}

// resolvePrimaryZone matches a Secondary's zone to exactly one zone on the
// Primary by identity (normalized name plus projected Views).
func resolvePrimaryZone(priCfg, localCfg *model.Config, localZone model.ZoneConfig) (int, map[string]bool, error) {
	visibleViews := visibleViewSet(priCfg.Views, listenerSet(localCfg.Listeners))
	wantName := normZoneName(localZone.Name)
	var matches []int
	for j, pz := range priCfg.Zones {
		projViews, visible, _ := projectScope(pz.Views, visibleViews)
		if !visible {
			continue
		}
		if normZoneName(pz.Name) == wantName && sameStringSet(projViews, localZone.Views) {
			matches = append(matches, j)
		}
	}
	if len(matches) != 1 {
		return -1, nil, errors.New("zone cannot be matched unambiguously on the Primary; refresh and try again")
	}
	return matches[0], visibleViews, nil
}

func recordKeyMatches(a, b model.RecordConfig) bool {
	return a.Name == b.Name &&
		strings.EqualFold(a.Type, b.Type) &&
		effectiveTTL(a.TTL) == effectiveTTL(b.TTL) &&
		a.Value == b.Value &&
		sameStringSet(a.Views, b.Views)
}

func effectiveTTL(ttl uint32) uint32 {
	if ttl == 0 {
		return 300
	}
	return ttl
}

// mergeZoneRecords merges an edited record list from the Secondary onto the
// Primary zone's records, keeping records scoped solely to Primary-only views
// and rejecting edits that alter or remove mixed-scope records.
func mergeZoneRecords(priRecords, localRecords, nextRecords []model.RecordConfig, visibleViews map[string]bool) ([]model.RecordConfig, error) {
	normLocal := normalizeRecords(localRecords)
	normNext := normalizeRecords(nextRecords)
	if reflect.DeepEqual(normLocal, normNext) {
		return slices.Clone(priRecords), nil
	}

	type slot struct {
		hidden bool
		rec    model.RecordConfig
	}
	var priSlots []slot
	consumed := make([]bool, len(normNext))
	restored := make([]model.RecordConfig, len(normNext))
	copy(restored, normNext)

	for _, pr := range priRecords {
		projViews, visible, hiddenViews := projectScope(pr.Views, visibleViews)
		if !visible {
			priSlots = append(priSlots, slot{hidden: true, rec: pr})
			continue
		}
		priSlots = append(priSlots, slot{hidden: false})
		if len(hiddenViews) == 0 {
			continue
		}
		projRec := pr
		projRec.Views = projViews
		matched := -1
		for i, nr := range normNext {
			if !consumed[i] && recordKeyMatches(projRec, nr) {
				matched = i
				break
			}
		}
		if matched < 0 {
			return nil, errors.New("cannot modify or remove a record scoped to Primary-only views from this Secondary")
		}
		consumed[matched] = true
		restored[matched].Views = slices.Clone(pr.Views)
	}

	out := make([]model.RecordConfig, 0, len(priSlots)+len(restored))
	nextIdx := 0
	for _, s := range priSlots {
		if s.hidden {
			out = append(out, s.rec)
		} else if nextIdx < len(restored) {
			out = append(out, restored[nextIdx])
			nextIdx++
		}
	}
	out = append(out, restored[nextIdx:]...)
	return out, nil
}

// mergeViews merges Secondary's edited views onto Primary's views, preserving
// Primary-only views and listeners, and answering with a conflict error when
// an edit is ambiguous.
func mergeViews(priViews, localViews, nextViews []model.ViewConfig, localListeners map[string]bool) ([]model.ViewConfig, error) {
	if reflect.DeepEqual(localViews, nextViews) {
		return slices.Clone(priViews), nil
	}

	nextByName := make(map[string]model.ViewConfig, len(nextViews))
	nextPos := make(map[string]int, len(nextViews))
	for i, nv := range nextViews {
		if _, dup := nextByName[nv.Name]; dup {
			// Let Primary validation report duplicate names cleanly.
			return nil, fmt.Errorf("duplicate view name %q", nv.Name)
		}
		nextByName[nv.Name] = nv
		nextPos[nv.Name] = i
	}

	type priInfo struct {
		view       model.ViewConfig
		visible    bool
		projList   []string
		hiddenList []string
		priIndex   int
	}
	infos := make([]priInfo, len(priViews))
	priByName := make(map[string]priInfo, len(priViews))
	hasHidden := false
	for i, pv := range priViews {
		projList, visible, hiddenList := projectScope(pv.Listeners, localListeners)
		info := priInfo{view: pv, visible: visible, projList: projList, hiddenList: hiddenList, priIndex: i}
		infos[i] = info
		priByName[pv.Name] = info
		if !visible {
			hasHidden = true
		}
	}

	// Reject name collision with a Primary-only view.
	for _, nv := range nextViews {
		if info, exists := priByName[nv.Name]; exists && !info.visible {
			return nil, fmt.Errorf("view %q already exists on the Primary with listeners not present on this Node", nv.Name)
		}
	}

	// Build updated visible views and check deletions/listener edits on mixed views.
	updatedVisible := make(map[string]model.ViewConfig)
	for _, info := range infos {
		if !info.visible {
			continue
		}
		nv, kept := nextByName[info.view.Name]
		if !kept {
			if len(info.hiddenList) > 0 {
				return nil, fmt.Errorf("view %q is also scoped to listeners on the Primary and cannot be removed from this Secondary", info.view.Name)
			}
			continue
		}
		if len(info.hiddenList) > 0 {
			if !sameStringSet(nv.Listeners, info.projList) {
				return nil, fmt.Errorf("view %q references listeners that only exist on the Primary; edit its listeners on the Primary", info.view.Name)
			}
			merged := nv
			merged.Listeners = slices.Clone(info.view.Listeners)
			updatedVisible[info.view.Name] = merged
		} else {
			updatedVisible[info.view.Name] = nv
		}
	}

	if !hasHidden {
		out := make([]model.ViewConfig, 0, len(nextViews))
		for _, nv := range nextViews {
			if merged, ok := updatedVisible[nv.Name]; ok {
				out = append(out, merged)
			} else {
				out = append(out, nv)
			}
		}
		return out, nil
	}

	// With hidden views present, check for ambiguous reordering or insertions across hidden views.
	// Check surviving existing visible views in nextViews order: if two surviving
	// views swapped order and a hidden view sits between them in priViews, reject.
	var survivingNext []priInfo
	for _, nv := range nextViews {
		if info, exists := priByName[nv.Name]; exists && info.visible {
			survivingNext = append(survivingNext, info)
		}
	}
	hasHiddenBetween := func(a, b int) bool {
		if a > b {
			a, b = b, a
		}
		for k := a + 1; k < b; k++ {
			if !infos[k].visible {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(survivingNext); i++ {
		for j := i + 1; j < len(survivingNext); j++ {
			if survivingNext[i].priIndex > survivingNext[j].priIndex && hasHiddenBetween(survivingNext[i].priIndex, survivingNext[j].priIndex) {
				return nil, errors.New("reordering views across a Primary-only view is ambiguous; reorder views on the Primary")
			}
		}
	}

	// Group views into contiguous runs separated by hidden views.
	// Each new view must fall cleanly either within a visible run (not separated
	// from its neighbors by a hidden view) or at the end.
	var newBefore = make(map[int][]model.ViewConfig) // priIndex -> new views inserted right before it
	var trailingNew []model.ViewConfig
	for i, nv := range nextViews {
		if _, exists := priByName[nv.Name]; exists {
			continue
		}
		// Find nearest existing surviving visible neighbor before and after in nextViews.
		prevPri, nextPri := -1, -1
		for p := i - 1; p >= 0; p-- {
			if info, exists := priByName[nextViews[p].Name]; exists && info.visible {
				prevPri = info.priIndex
				break
			}
		}
		for q := i + 1; q < len(nextViews); q++ {
			if info, exists := priByName[nextViews[q].Name]; exists && info.visible {
				nextPri = info.priIndex
				break
			}
		}
		switch {
		case nextPri < 0:
			trailingNew = append(trailingNew, nv)
		case prevPri < 0:
			// Inserted before the first visible view: ambiguous if a hidden view precedes nextPri.
			if hasHiddenBetween(-1, nextPri) {
				return nil, fmt.Errorf("inserting view %q before a Primary-only view is ambiguous; add it on the Primary", nv.Name)
			}
			newBefore[nextPri] = append(newBefore[nextPri], nv)
		default:
			if hasHiddenBetween(prevPri, nextPri) {
				return nil, fmt.Errorf("inserting view %q between views separated by a Primary-only view is ambiguous; add it on the Primary", nv.Name)
			}
			newBefore[nextPri] = append(newBefore[nextPri], nv)
		}
	}

	// Reconstruct: within each contiguous run of visible slots between hidden
	// views, emit surviving visible views in nextViews order (with any local
	// newBefore insertions); keep hidden views at their exact positions.
	out := make([]model.ViewConfig, 0, len(priViews)+len(trailingNew))
	for i := 0; i < len(infos); {
		if !infos[i].visible {
			out = append(out, infos[i].view)
			i++
			continue
		}
		start := i
		for i < len(infos) && infos[i].visible {
			i++
		}
		// Collect surviving views in this contiguous visible run [start, i), sorted by nextPos.
		var run []priInfo
		for k := start; k < i; k++ {
			if _, ok := updatedVisible[infos[k].view.Name]; ok {
				run = append(run, infos[k])
			}
		}
		sort.Slice(run, func(a, b int) bool {
			return nextPos[run[a].view.Name] < nextPos[run[b].view.Name]
		})
		for _, item := range run {
			out = append(out, newBefore[item.priIndex]...)
			out = append(out, updatedVisible[item.view.Name])
		}
	}
	out = append(out, trailingNew...)
	return out, nil
}

// mergeZones merges Secondary's edited zones onto Primary's zones, preserving
// Primary-only zones, hidden zone/record views, and file-backed zones.
func mergeZones(priZones, localZones, nextZones []model.ZoneConfig, visibleViews map[string]bool) ([]model.ZoneConfig, error) {
	if reflect.DeepEqual(localZones, nextZones) {
		return slices.Clone(priZones), nil
	}

	type priZoneInfo struct {
		zone         model.ZoneConfig
		visible      bool
		projViews    []string
		hiddenViews  []string
		hasHiddenRec bool
	}
	priInfos := make([]priZoneInfo, len(priZones))
	for i, pz := range priZones {
		projViews, visible, hiddenViews := projectScope(pz.Views, visibleViews)
		hasHiddenRec := false
		for _, r := range pz.Records {
			if _, recVis, _ := projectScope(r.Views, visibleViews); !recVis {
				hasHiddenRec = true
				break
			}
		}
		priInfos[i] = priZoneInfo{
			zone:         pz,
			visible:      visible,
			projViews:    projViews,
			hiddenViews:  hiddenViews,
			hasHiddenRec: hasHiddenRec,
		}
	}

	findLocalZone := func(name string, views []string) (model.ZoneConfig, bool) {
		n := normZoneName(name)
		for _, lz := range localZones {
			if normZoneName(lz.Name) == n && sameStringSet(lz.Views, views) {
				return lz, true
			}
		}
		return model.ZoneConfig{}, false
	}

	matchedNext := make([]bool, len(nextZones))
	out := make([]model.ZoneConfig, 0, len(priZones)+len(nextZones))

	for _, info := range priInfos {
		if !info.visible {
			out = append(out, info.zone)
			continue
		}
		pzName := normZoneName(info.zone.Name)
		var matches []int
		for j, nz := range nextZones {
			if !matchedNext[j] && normZoneName(nz.Name) == pzName && sameStringSet(nz.Views, info.projViews) {
				matches = append(matches, j)
			}
		}
		if len(matches) > 1 {
			return nil, fmt.Errorf("zone %q cannot be matched unambiguously on the Primary", info.zone.Name)
		}
		if len(matches) == 0 {
			// Deleted on Secondary.
			if len(info.hiddenViews) > 0 {
				return nil, fmt.Errorf("zone %q is also scoped to views on the Primary and cannot be removed from this Secondary", info.zone.Name)
			}
			if info.hasHiddenRec {
				return nil, fmt.Errorf("zone %q contains records scoped to Primary-only views and cannot be removed from this Secondary", info.zone.Name)
			}
			continue
		}
		j := matches[0]
		matchedNext[j] = true
		nz := nextZones[j]
		lz, hasLocal := findLocalZone(info.zone.Name, info.projViews)
		if hasLocal && reflect.DeepEqual(lz, nz) {
			// Unchanged on Secondary -> keep Primary's zone verbatim (including File/Raw/hidden Views/Records).
			out = append(out, info.zone)
			continue
		}
		merged := nz
		if info.zone.File != "" {
			if hasLocal && nz.Raw == lz.Raw && nz.File == "" {
				merged.File = info.zone.File
				merged.Raw = info.zone.Raw
			} else if nz.File != info.zone.File || nz.Raw != info.zone.Raw {
				return nil, fmt.Errorf("zone %q uses a zone file on the Primary and must be edited on the Primary", info.zone.Name)
			}
		}
		if len(info.hiddenViews) > 0 {
			merged.Views = slices.Clone(info.zone.Views)
		}
		var baseRecs []model.RecordConfig
		if hasLocal {
			baseRecs = lz.Records
		}
		recs, err := mergeZoneRecords(info.zone.Records, baseRecs, nz.Records, visibleViews)
		if err != nil {
			return nil, fmt.Errorf("zone %q: %w", info.zone.Name, err)
		}
		merged.Records = recs
		out = append(out, merged)
	}

	// Remaining unmatched zones in nextZones are newly added (or renamed/rescoped).
	for j, nz := range nextZones {
		if matchedNext[j] {
			continue
		}
		nzName := normZoneName(nz.Name)
		for _, info := range priInfos {
			if info.visible || normZoneName(info.zone.Name) != nzName {
				continue
			}
			if len(nz.Views) == 0 || len(info.zone.Views) == 0 {
				return nil, fmt.Errorf("zone %q conflicts with a zone scoped to Primary-only views", nz.Name)
			}
		}
		out = append(out, nz)
	}
	return out, nil
}

// mergeBlocklists merges Secondary's edited blocklists onto Primary's blocklists.
func mergeBlocklists(priLists, localLists, nextLists []model.BlocklistConfig, visibleViews map[string]bool) ([]model.BlocklistConfig, error) {
	if reflect.DeepEqual(localLists, nextLists) {
		return slices.Clone(priLists), nil
	}

	localByName := make(map[string]model.BlocklistConfig, len(localLists))
	for _, lb := range localLists {
		localByName[lb.Name] = lb
	}
	nextByName := make(map[string]model.BlocklistConfig, len(nextLists))
	for _, nb := range nextLists {
		nextByName[nb.Name] = nb
	}

	priNames := make(map[string]bool, len(priLists))
	hiddenNames := make(map[string]bool)
	hiddenCatalogs := make(map[string]bool)
	out := make([]model.BlocklistConfig, 0, len(priLists)+len(nextLists))

	for _, pb := range priLists {
		priNames[pb.Name] = true
		projViews, visible, hiddenViews := projectScope(pb.Views, visibleViews)
		if !visible {
			hiddenNames[pb.Name] = true
			if pb.Catalog != "" {
				hiddenCatalogs[pb.Catalog] = true
			}
			out = append(out, pb)
			continue
		}
		nb, kept := nextByName[pb.Name]
		if !kept {
			if len(hiddenViews) > 0 {
				return nil, fmt.Errorf("blocklist %q is also scoped to views on the Primary and cannot be removed from this Secondary", pb.Name)
			}
			continue
		}
		if lb, ok := localByName[pb.Name]; ok && reflect.DeepEqual(lb, nb) {
			out = append(out, pb)
			continue
		}
		if len(hiddenViews) > 0 {
			if !sameStringSet(nb.Views, projViews) {
				return nil, fmt.Errorf("blocklist %q is also scoped to views on the Primary; edit its views on the Primary", pb.Name)
			}
			merged := nb
			merged.Views = slices.Clone(pb.Views)
			out = append(out, merged)
		} else {
			out = append(out, nb)
		}
	}

	for _, nb := range nextLists {
		if priNames[nb.Name] {
			if hiddenNames[nb.Name] {
				return nil, fmt.Errorf("blocklist %q already exists on the Primary for Primary-only views", nb.Name)
			}
			continue
		}
		if nb.Catalog != "" && hiddenCatalogs[nb.Catalog] {
			return nil, fmt.Errorf("blocklist catalog %q is already subscribed on the Primary for Primary-only views", nb.Catalog)
		}
		out = append(out, nb)
	}
	return out, nil
}

// mergeRules merges Secondary's edited custom rules onto Primary's custom rules.
func mergeRules(priRules, localRules, nextRules []model.RuleConfig, visibleViews map[string]bool) ([]model.RuleConfig, error) {
	if reflect.DeepEqual(localRules, nextRules) {
		return slices.Clone(priRules), nil
	}

	type slot struct {
		hidden bool
		rule   model.RuleConfig
	}
	var slots []slot
	consumed := make([]bool, len(nextRules))
	restored := slices.Clone(nextRules)

	for _, pr := range priRules {
		projViews, visible, hiddenViews := projectScope(pr.Views, visibleViews)
		if !visible {
			slots = append(slots, slot{hidden: true, rule: pr})
			continue
		}
		slots = append(slots, slot{hidden: false})
		if len(hiddenViews) == 0 {
			continue
		}
		matched := -1
		for i, nr := range nextRules {
			if !consumed[i] && nr.Rule == pr.Rule && nr.Comment == pr.Comment && sameStringSet(projViews, nr.Views) {
				matched = i
				break
			}
		}
		if matched < 0 {
			return nil, errors.New("cannot modify or remove a custom rule scoped to Primary-only views from this Secondary")
		}
		consumed[matched] = true
		restored[matched].Views = slices.Clone(pr.Views)
	}

	out := make([]model.RuleConfig, 0, len(slots)+len(restored))
	nextIdx := 0
	for _, s := range slots {
		if s.hidden {
			out = append(out, s.rule)
		} else if nextIdx < len(restored) {
			out = append(out, restored[nextIdx])
			nextIdx++
		}
	}
	out = append(out, restored[nextIdx:]...)
	return out, nil
}

// projectConfigForApply merges ONLY the shared sections changed relative to
// localCfg onto priCfg. Returns the merged Primary config and whether any
// shared (non-auth) or auth section changed.
func mergeSharedForPrimary(priCfg, localCfg, nextCfg *model.Config, v model.SecretVault) (priNext *model.Config, sharedChanged, authChanged bool, conflictErr error, internalErr error) {
	localNorm := store.Normalize(localCfg)
	nextNorm := store.Normalize(nextCfg)
	nextNorm.Auth.PreserveOmitted(localNorm.Auth)

	priNext = priCfg.Clone()
	localListeners := listenerSet(localNorm.Listeners)
	visibleViews := visibleViewSet(priCfg.Views, localListeners)

	if sectionChanged(localNorm, nextNorm, v, "site") {
		priNext.Site = nextNorm.Site
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "views") {
		merged, err := mergeViews(priCfg.Views, localNorm.Views, nextNorm.Views, localListeners)
		if err != nil {
			return nil, false, false, err, nil
		}
		priNext.Views = merged
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "zones") {
		merged, err := mergeZones(priCfg.Zones, localNorm.Zones, nextNorm.Zones, visibleViews)
		if err != nil {
			return nil, false, false, err, nil
		}
		priNext.Zones = merged
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "reverse_resolvers") {
		if sectionChanged(store.Normalize(priCfg), localNorm, v, "reverse_resolvers") {
			return nil, false, false, errors.New("reverse_resolvers changed on the Primary"), nil
		}
		priNext.ReverseResolvers = nextNorm.ReverseResolvers
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "blocklists") {
		merged, err := mergeBlocklists(priCfg.Blocklists, localNorm.Blocklists, nextNorm.Blocklists, visibleViews)
		if err != nil {
			return nil, false, false, err, nil
		}
		priNext.Blocklists = merged
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "rules") {
		merged, err := mergeRules(priCfg.Rules, localNorm.Rules, nextNorm.Rules, visibleViews)
		if err != nil {
			return nil, false, false, err, nil
		}
		priNext.Rules = merged
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "blocking") {
		priNext.Blocking = nextNorm.Blocking
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "protections") {
		priNext.Protections = nextNorm.Protections
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "upstream") {
		priNext.Upstream = nextNorm.Upstream
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "cache") {
		priNext.Cache = nextNorm.Cache
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "dnssec") {
		priNext.DNSSEC = nextNorm.DNSSEC
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "vpn") {
		merged, err := mergeVPN(priCfg.VPN, localNorm.VPN, nextNorm.VPN, v)
		if err != nil {
			return nil, false, false, nil, err
		}
		priNext.VPN = merged
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "archive") {
		prepared, err := prepareArchiveForPrimary(localNorm.Archive, nextNorm.Archive, v)
		if err != nil {
			return nil, false, false, nil, err
		}
		priNext.Archive = prepared
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "assistant") {
		prepared, err := prepareAssistantForPrimary(localNorm.Assistant, nextNorm.Assistant, v)
		if err != nil {
			return nil, false, false, nil, err
		}
		priNext.Assistant = prepared
		sharedChanged = true
	}
	if sectionChanged(localNorm, nextNorm, v, "auth") {
		prepared, err := prepareAuthForPrimary(localNorm.Auth, nextNorm.Auth, v)
		if err != nil {
			return nil, false, false, nil, err
		}
		priNext.Auth = prepared
		priNext.Auth.ExportExplicit = true
		authChanged = true
	}
	return priNext, sharedChanged, authChanged, nil, nil
}
