package model

import (
	"maps"
	"slices"
)

// EachSecret calls fn for every secret in c, with its AAD label and a stable
// path keyed by names (not indexes) so values can be matched across revisions.
// Returned values are written back. This is the ONLY list of secret fields:
// sealing, redaction and HA re-wrapping all go through it.
func (c *Config) EachSecret(fn func(path, aad string, s Secret) (Secret, error)) error {
	visit := func(path, aad string, s *Secret) error {
		v, err := fn(path, aad, *s)
		if err != nil {
			return err
		}
		*s = v
		return nil
	}
	for i := range c.VPN.Profiles {
		p := &c.VPN.Profiles[i]
		if err := visit("vpn.profiles["+p.Name+"].private_key", AADWireGuardPrivateKey, &p.PrivateKey); err != nil {
			return err
		}
		if err := visit("vpn.profiles["+p.Name+"].preshared_key", AADWireGuardPSK, &p.PresharedKey); err != nil {
			return err
		}
	}
	if m := c.VPN.Mullvad; m != nil {
		if err := visit("vpn.mullvad.private_key", AADWireGuardPrivateKey, &m.PrivateKey); err != nil {
			return err
		}
	}
	for _, credential := range []struct {
		path, aad string
		value     *Secret
	}{
		{"archive.write_user", AADArchiveWriteUser, &c.Archive.WriteUser},
		{"archive.write_password", AADArchiveWritePassword, &c.Archive.WritePassword},
		{"archive.read_user", AADArchiveReadUser, &c.Archive.ReadUser},
		{"archive.read_password", AADArchiveReadPassword, &c.Archive.ReadPassword},
		{"assistant.api_key", AADAssistantAPIKey, &c.Assistant.APIKey},
	} {
		if err := visit(credential.path, credential.aad, credential.value); err != nil {
			return err
		}
	}
	if err := visit("tls.key_pem", AADTLSKey, &c.TLS.KeyPEM); err != nil {
		return err
	}
	if a := c.TLS.ACME; a != nil {
		for _, k := range slices.Sorted(maps.Keys(a.Credentials)) {
			s := a.Credentials[k]
			if err := visit("tls.acme.credentials["+k+"]", AADACMEToken, &s); err != nil {
				return err
			}
			a.Credentials[k] = s
		}
	}
	if err := visit("ha.token", AADHAToken, &c.HA.Token); err != nil {
		return err
	}
	for i := range c.Auth.Realms {
		r := &c.Auth.Realms[i]
		path := "auth.realms[" + r.ID + "]"
		if err := visit(path+".client_secret", AADOIDCClientSecret, &r.ClientSecret); err != nil {
			return err
		}
		if err := visit(path+".scim_token", AADSCIMToken, &r.SCIMToken); err != nil {
			return err
		}
	}
	for i := range c.Auth.Users {
		u := &c.Auth.Users[i]
		if err := visit("auth.users["+u.Username+"].password_hash", AADPasswordHash, &u.PasswordHash); err != nil {
			return err
		}
	}
	return nil
}

// Clone copies c deeply enough that EachSecret on the copy never changes c.
// Other slices are shared: treat a loaded Config as immutable.
func (c *Config) Clone() *Config {
	out := *c
	if c.Upstream.ODoHShare != nil {
		out.Upstream.ODoHShare = new(*c.Upstream.ODoHShare)
	}
	out.VPN.Profiles = slices.Clone(c.VPN.Profiles)
	if c.VPN.Mullvad != nil {
		m := *c.VPN.Mullvad
		out.VPN.Mullvad = &m
	}
	if c.TLS.ACME != nil {
		a := *c.TLS.ACME
		a.Credentials = maps.Clone(a.Credentials)
		out.TLS.ACME = &a
	}
	out.Auth.Users = slices.Clone(c.Auth.Users)
	out.Auth.Realms = slices.Clone(c.Auth.Realms)
	for i := range out.Auth.Realms {
		r := &out.Auth.Realms[i]
		r.Scopes = slices.Clone(r.Scopes)
		r.AllowedGroups = slices.Clone(r.AllowedGroups)
	}
	out.Protections.Enabled = slices.Clone(c.Protections.Enabled)
	out.DNSSEC = c.DNSSEC.Clone()
	if len(c.ReverseResolvers) > 0 {
		out.ReverseResolvers = make([]ReverseResolverConfig, len(c.ReverseResolvers))
		for i, r := range c.ReverseResolvers {
			r.CIDRs = slices.Clone(r.CIDRs)
			out.ReverseResolvers[i] = r
		}
	}
	return &out
}

// Redacted returns a copy with every set secret replaced by RedactedMarker.
func (c *Config) Redacted() *Config {
	out := c.Clone()
	_ = out.EachSecret(func(_, _ string, s Secret) (Secret, error) { return s.Redacted(), nil })
	return out
}
