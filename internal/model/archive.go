package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// ArchiveConfig configures the Lookup Archive shared by the Nodes.
type ArchiveConfig struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	URL           string `yaml:"url" json:"url"`
	CAPEM         string `yaml:"ca_pem" json:"ca_pem"`
	Database      string `yaml:"database" json:"database"`
	Table         string `yaml:"table" json:"table"`
	WriteUser     Secret `yaml:"write_user" json:"write_user"`
	WritePassword Secret `yaml:"write_password" json:"write_password"`
	ReadUser      Secret `yaml:"read_user" json:"read_user"`
	ReadPassword  Secret `yaml:"read_password" json:"read_password"`
	RetentionDays int    `yaml:"retention_days" json:"retention_days"`
}

const (
	AADArchiveWriteUser     = "archive-write-user"
	AADArchiveWritePassword = "archive-write-password"
	AADArchiveReadUser      = "archive-read-user"
	AADArchiveReadPassword  = "archive-read-password"
)

var archiveIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func ValidArchiveIdentifier(s string) bool { return archiveIdentifier.MatchString(s) }

func ValidArchiveURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return false
	}
	addr, err := netip.ParseAddrPort(u.Host)
	return err == nil && addr.Port() != 0 && addr.Addr().Zone() == ""
}
