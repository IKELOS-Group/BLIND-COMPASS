package filter

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const maxBody = 64 << 20

func listURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, errors.New("invalid list URL")
	}
	switch u.Scheme {
	case "https":
		if u.Hostname() == "" {
			return nil, errors.New("HTTPS list URL requires a host")
		}
	case "file":
		if !strings.HasPrefix(raw, "file://") || u.RawQuery != "" ||
			(u.Path == "" && (u.Host == "" || u.Host == "localhost")) {
			return nil, errors.New("invalid file list URL")
		}
	default:
		return nil, errors.New("list URL must use https:// or file://")
	}
	return u, nil
}

func httpsRedirect(original func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("filter redirect must use HTTPS without userinfo")
		}
		if len(via) >= 10 {
			return errors.New("too many filter redirects")
		}
		if original != nil {
			if err := original(req, via); err != nil {
				return err
			}
		}
		if req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("filter redirect must use HTTPS without userinfo")
		}
		return nil
	}
}

func (e *Engine) fetch(ctx context.Context, l listState) (string, error) {
	if l.location.Scheme == "file" {
		return e.readLocal(&l.location)
	}
	if e.opts.Client == nil {
		return "", errors.New("HTTPS filter lists require a tunnel HTTP client with an explicit transport")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.location.String(), nil)
	if err != nil {
		return "", errors.New("create HTTPS list request: invalid URL")
	}
	// Read gzip ourselves so both wire and expanded bodies are bounded.
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := e.opts.Client.Do(req)
	if err != nil {
		// The URL is already available in ListStatus. Strip net/http's URL
		// wrapper from the diagnostic, which can include redirect targets.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", fmt.Errorf("fetch HTTPS list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTPS list returned status %d", resp.StatusCode)
	}
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if typ == "text/html" || typ == "application/xhtml+xml" {
		return "", errors.New("HTTPS list returned HTML")
	}
	if resp.ContentLength > maxBody {
		return "", errors.New("list exceeds 64 MiB")
	}
	body, err := readBody(resp.Body, resp.Header.Get("Content-Encoding"), resp.ContentLength)
	if err != nil {
		return "", err
	}
	if !hasRules(body, l.config.Format) {
		return "", errors.New("HTTPS list has no usable rules")
	}
	return body, nil
}

func hasRules(body, format string) bool {
	for line := range strings.Lines(body) {
		found := false
		walkLine(line, format, false, false, func(ruleSpec) bool {
			found = true
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func (e *Engine) readLocal(u *url.URL) (string, error) {
	base, err := filepath.Abs(e.opts.BaseDir)
	if err != nil {
		return "", fmt.Errorf("resolve filter base directory: %w", err)
	}
	path := filepath.FromSlash(u.Path)
	if u.Host != "" && u.Host != "localhost" {
		// file://relative/path is a path relative to BaseDir.
		path = u.Host + path
	}
	if filepath.IsAbs(path) {
		path, err = filepath.Rel(base, path)
		if err != nil {
			return "", fmt.Errorf("resolve local list path: %w", err)
		}
	}
	if !filepath.IsLocal(path) {
		return "", errors.New("file list is outside the base directory")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return "", fmt.Errorf("open filter base directory: %w", err)
	}
	defer root.Close()
	info, err := root.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat local list: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxBody {
		return "", errors.New("file list must be a regular file of at most 64 MiB")
	}
	file, err := root.Open(path)
	if err != nil {
		return "", fmt.Errorf("open local list: %w", err)
	}
	defer file.Close()
	return readBody(file, "", -1)
}

func readBody(r io.Reader, encoding string, contentLength int64) (string, error) {
	wire := &io.LimitedReader{R: r, N: maxBody + 1}
	buffer := bufio.NewReader(wire)
	var body io.Reader = buffer
	header, _ := buffer.Peek(2)
	switch {
	case strings.EqualFold(encoding, "gzip"), len(header) == 2 && header[0] == 0x1f && header[1] == 0x8b:
		z, err := gzip.NewReader(buffer)
		if err != nil {
			return "", fmt.Errorf("open gzip filter list: %w", err)
		}
		defer z.Close()
		body = z
	case encoding != "" && !strings.EqualFold(encoding, "identity"):
		return "", errors.New("unsupported filter content encoding")
	}

	var data strings.Builder
	n, err := io.Copy(&data, io.LimitReader(body, maxBody+1))
	if n > maxBody || wire.N == 0 {
		return "", errors.New("list exceeds 64 MiB")
	}
	if err == nil && maxBody+1-wire.N < contentLength {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return "", fmt.Errorf("read filter list: %w", err)
	}
	s := strings.TrimPrefix(data.String(), "\ufeff")
	if strings.HasPrefix(strings.TrimSpace(s), "<") {
		return "", errors.New("filter list contains HTML or XML")
	}
	return s, nil
}

func (e *Engine) cachePath(rawURL string) string {
	return filepath.Join(e.opts.CacheDir, fmt.Sprintf("%x.list", sha256.Sum256([]byte(rawURL))))
}

func (e *Engine) loadInitial(l *listState) {
	if l.location.Scheme == "file" {
		body, err := e.readLocal(&l.location)
		if err != nil {
			l.status.LastError = err.Error()
			return
		}
		l.body, l.status.UpdatedAt = body, e.opts.Clock()
		return
	}
	if e.opts.CacheDir == "" {
		return
	}
	f, err := os.Open(e.cachePath(l.config.URL))
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBody {
		return
	}
	body, err := readBody(f, "", -1)
	if err == nil {
		l.body, l.status.UpdatedAt = body, info.ModTime()
	}
}

func (e *Engine) saveCache(rawURL, body string) error {
	if err := os.MkdirAll(e.opts.CacheDir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(e.opts.CacheDir, ".filter-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, writeErr := io.WriteString(f, body)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	return os.Rename(name, e.cachePath(rawURL))
}
