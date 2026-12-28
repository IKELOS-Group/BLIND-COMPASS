package model

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// AssistantConfig configures the self-hosted language model shared by the Nodes.
type AssistantConfig struct {
	Enabled         bool   `yaml:"enabled" json:"enabled"`
	URL             string `yaml:"url" json:"url"`
	Address         string `yaml:"address" json:"address"`
	CAPEM           string `yaml:"ca_pem" json:"ca_pem"`
	Model           string `yaml:"model" json:"model"`
	APIKey          Secret `yaml:"api_key" json:"api_key"`
	MaxAnswerTokens int    `yaml:"max_answer_tokens" json:"max_answer_tokens"`
}

const AADAssistantAPIKey = "assistant-api-key"

// ValidAssistantURL reports whether raw is a valid base URL for the Assistant API:
// https://host[:port][/path] (or http only for loopback), without userinfo, query or fragment.
func ValidAssistantURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return false
		}
		if u.Scheme == "http" && !addr.Unmap().IsLoopback() {
			return false
		}
	} else {
		if strings.ContainsAny(host, "%/\\") {
			return false
		}
		if _, ok := dns.IsDomainName(host); !ok {
			return false
		}
		if u.Scheme == "http" && !strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
			return false
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// ParseAssistantAddress parses an optional ip or ip:port override for dialing the model server.
func ParseAssistantAddress(raw string) (addr netip.Addr, port uint16, hasPort bool, ok bool) {
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return netip.Addr{}, 0, false, false
		}
		return ap.Addr().Unmap(), ap.Port(), true, true
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		if a.Zone() != "" {
			return netip.Addr{}, 0, false, false
		}
		return a.Unmap(), 0, false, true
	}
	return netip.Addr{}, 0, false, false
}

// ValidAssistantAddress reports whether raw is a valid ip or ip:port override.
func ValidAssistantAddress(raw string) bool {
	_, _, _, ok := ParseAssistantAddress(raw)
	return ok
}
