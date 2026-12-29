package archive

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

const maxResponse = 32 << 20

type missingColumnError struct {
	status  int
	columns []string
}

func (e missingColumnError) Error() string {
	if e.status != 0 && e.status != http.StatusOK {
		return fmt.Sprintf("Lookup Archive returned HTTP %d", e.status)
	}
	return "Lookup Archive failed to execute request"
}

type account struct{ user, password string }

type clickHouse struct {
	url   url.URL
	http  *http.Client
	read  account
	write account
}

func newClickHouse(cfg model.ArchiveConfig, vault model.SecretVault) (*clickHouse, error) {
	if !model.ValidArchiveURL(cfg.URL) {
		return nil, errors.New("invalid Lookup Archive URL")
	}
	u, _ := url.Parse(cfg.URL)
	u.Path = "/"

	var roots *x509.CertPool
	if cfg.CAPEM != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("invalid Lookup Archive certificate")
		}
	}
	c := &clickHouse{url: *u}
	for _, credential := range []struct {
		secret model.Secret
		aad    string
		dest   *string
	}{
		{cfg.WriteUser, model.AADArchiveWriteUser, &c.write.user},
		{cfg.WritePassword, model.AADArchiveWritePassword, &c.write.password},
		{cfg.ReadUser, model.AADArchiveReadUser, &c.read.user},
		{cfg.ReadPassword, model.AADArchiveReadPassword, &c.read.password},
	} {
		if credential.secret == "" {
			continue
		}
		plain, err := vault.Open(credential.secret, credential.aad)
		if err != nil {
			clear(plain)
			return nil, errors.New("cannot open Lookup Archive credentials")
		}
		*credential.dest = string(plain)
		clear(plain)
	}

	c.http = &http.Client{
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			IdleConnTimeout:   60 * time.Second,
			MaxConnsPerHost:   8,
			MaxIdleConns:      8,
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

func (c *clickHouse) do(ctx context.Context, sql string, params url.Values, body []byte, read bool) ([]byte, error) {
	timeout, credentials := 30*time.Second, c.write
	if read {
		timeout, credentials = 20*time.Second, c.read
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	u := c.url
	params.Set("query", sql)
	params.Set("wait_end_of_query", "1")
	u.RawQuery = params.Encode()
	// Bound the URL before sending it, including encoded filter parameters.
	if len(u.RawQuery) > 64<<10 {
		return nil, invalid("archive query parameters are too large")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("cannot create Lookup Archive request")
	}
	req.Header.Set("X-ClickHouse-User", credentials.user)
	req.Header.Set("X-ClickHouse-Key", credentials.password)
	resp, err := c.http.Do(req)
	if err != nil {
		// Transport errors can include URL parameters with names and client addresses.
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("Lookup Archive request timed out")
		}
		return nil, errors.New("cannot reach Lookup Archive")
	}
	defer resp.Body.Close()
	// ClickHouse's error text can echo lookup rows, parameters or credentials.
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		if columns := missingColumns(resp.Header.Get("X-ClickHouse-Exception-Code"), snippet); len(columns) != 0 {
			return nil, missingColumnError{status: resp.StatusCode, columns: columns}
		}
		return nil, fmt.Errorf("Lookup Archive returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errors.New("cannot read Lookup Archive response")
	}
	if code := resp.Header.Get("X-ClickHouse-Exception-Code"); code != "" || (!read && len(bytes.TrimSpace(data)) != 0) {
		if columns := missingColumns(code, data); len(columns) != 0 {
			return nil, missingColumnError{status: resp.StatusCode, columns: columns}
		}
		return nil, errors.New("Lookup Archive failed to execute request")
	}
	return data, nil
}

func missingColumns(code string, body []byte) []string {
	if code != "47" && !bytes.Contains(body, []byte("UNKNOWN_IDENTIFIER")) &&
		!bytes.Contains(body, []byte("Missing columns")) && !bytes.Contains(body, []byte("Unknown expression")) {
		return nil
	}
	// ClickHouse may echo the entire SQL after the missing identifiers.
	message := string(body)
	for _, marker := range []string{" while processing", " in scope", " (query:"} {
		if i := strings.Index(strings.ToLower(message), marker); i >= 0 {
			message = message[:i]
		}
	}
	words := strings.FieldsFunc(message, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	})
	var columns []string
	for _, name := range []string{"client_name", "verdict", "do", "cd", "ad", "ede"} {
		if slices.Contains(words, name) {
			columns = append(columns, name)
		}
	}
	return columns
}

func isMissingColumnErr(err error, names ...string) bool {
	var target missingColumnError
	if !errors.As(err, &target) {
		return false
	}
	for _, name := range names {
		if slices.Contains(target.columns, name) {
			return true
		}
	}
	return false
}

// ClickHouse parses HTTP parameters in Escaped format after URL decoding.
var escapeParam = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r", "\x00", "\\0")
