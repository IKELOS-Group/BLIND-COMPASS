// Command blind-compassctl manages and validates blind-compass configurations
// and running daemons.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/unix"

	"blind-compass/internal/ikelos"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

var version = "dev"

const (
	defaultAPIURL = "http://127.0.0.1:8053"
	argonMemory   = 19 * 1024
	argonTime     = 2
	argonThreads  = 1
	minPassword   = 10
	maxPassword   = 1024
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "--version", "version":
		fmt.Fprintf(stdout, "blind-compassctl %s\n", version)
		return 0
	case "setup-token":
		return cmdSetupToken(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "config":
		return cmdConfig(args[1:], stdin, stdout, stderr)
	case "backup":
		return cmdBackup(args[1:], stdin, stdout, stderr)
	case "import", "import-ikelos":
		return cmdImport(args[1:], stdout, stderr)
	case "bench":
		return cmdBench(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "rotate":
		return cmdRotate(args[1:], stdout, stderr)
	case "ha":
		return cmdHA(args[1:], stdout, stderr)
	case "hash-password":
		return cmdHashPassword(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "blind-compassctl: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: blind-compassctl <command> [flags]

Commands:
  setup-token [--data-dir DIR]    Print the one-time setup token from the data directory
  check [-f FILE | FILE]          Validate a blind-compass YAML configuration offline
  config export [flags]           Export configuration YAML from a running daemon
  config apply [flags]            Apply configuration YAML to a running daemon
  backup <subcommand> [flags]     Create, verify, restore or list portable encrypted backups
  import [flags]                  Import site YAML, BIND zones, CoreDNS or AdGuard Home (alias: import-ikelos)
  bench [flags]                   Re-benchmark upstream routes on the running daemon
  status [flags]                  Show daemon, egress, upstream, and cache status
  rotate [flags]                  Trigger an immediate make-before-break VPN exit rotation
  ha status [flags]               Show HA replication status
  hash-password                   Hash a password read from stdin into an argon2id PHC string
  version                         Print version`)
}

func cmdSetupToken(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := os.Getenv("BLIND_COMPASS_DATA_DIR")
	if dir == "" {
		dir = "/var/lib/blind-compass"
	}
	fs.StringVar(&dir, "data-dir", dir, "daemon data directory (env BLIND_COMPASS_DATA_DIR)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: blind-compassctl setup-token [--data-dir DIR]")
		return 2
	}
	path := filepath.Join(dir, "setup-token")
	if err := printSetupToken(path, stdout); err != nil {
		fmt.Fprintf(stderr, "setup-token: %v\n", err)
		return 1
	}
	return 0
}

func printSetupToken(path string, stdout io.Writer) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return errors.New("expected a regular 0600 setup token file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1025))
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(data))
	if len(data) > 1024 || token == "" || strings.ContainsAny(token, "\r\n\x00") {
		return errors.New("invalid setup token file")
	}
	_, err = fmt.Fprintln(stdout, token)
	return err
}

// ---- API client ----

type apiFlags struct {
	baseURL   string
	tokenFile string
	caFile    string
}

func (f *apiFlags) register(fs *flag.FlagSet) {
	defURL := defaultAPIURL
	if env := strings.TrimSpace(os.Getenv("BLIND_COMPASS_URL")); env != "" {
		defURL = env
	}
	fs.StringVar(&f.baseURL, "url", defURL, "daemon control API base URL (env BLIND_COMPASS_URL)")
	fs.StringVar(&f.tokenFile, "token-file", "", "file containing API bearer token (falls back to BLIND_COMPASS_TOKEN)")
	fs.StringVar(&f.caFile, "ca-file", "", "optional PEM CA certificate for verifying HTTPS control API")
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func (f *apiFlags) client(timeout time.Duration) (*apiClient, error) {
	u, err := url.Parse(strings.TrimRight(f.baseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid --url %q: expected http(s)://host:port", f.baseURL)
	}
	token, err := f.loadToken()
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: true,
	}
	if f.caFile != "" {
		pemData, err := os.ReadFile(f.caFile)
		if err != nil {
			return nil, fmt.Errorf("read --ca-file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("--ca-file contains no valid PEM certificates")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	}
	return &apiClient{
		baseURL: u.String(),
		token:   token,
		http:    &http.Client{Timeout: timeout, Transport: transport},
	}, nil
}

func (f *apiFlags) loadToken() (string, error) {
	if f.tokenFile != "" {
		data, err := os.ReadFile(f.tokenFile)
		if err != nil {
			return "", fmt.Errorf("read --token-file: %w", err)
		}
		tok := strings.TrimSpace(string(data))
		if tok == "" {
			return "", fmt.Errorf("token file %s is empty", f.tokenFile)
		}
		return tok, nil
	}
	tok := strings.TrimSpace(os.Getenv("BLIND_COMPASS_TOKEN"))
	if tok == "" {
		return "", errors.New("API token required: set BLIND_COMPASS_TOKEN or pass --token-file")
	}
	return tok, nil
}

type apiErrorBody struct {
	Error  string `json:"error"`
	Fields []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"fields"`
}

func (c *apiClient) do(ctx context.Context, method, path, contentType string, body []byte, extraHeaders map[string]string) ([]byte, http.Header, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, resp.Header, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var eb apiErrorBody
		if json.Unmarshal(data, &eb) == nil && eb.Error != "" {
			if len(eb.Fields) > 0 {
				var b strings.Builder
				fmt.Fprintf(&b, "%s (HTTP %d):", eb.Error, resp.StatusCode)
				for _, fld := range eb.Fields {
					fmt.Fprintf(&b, "\n  - %s: %s", fld.Path, fld.Message)
				}
				return nil, resp.Header, errors.New(b.String())
			}
			return nil, resp.Header, fmt.Errorf("%s (HTTP %d)", eb.Error, resp.StatusCode)
		}
		return nil, resp.Header, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, resp.Header, nil
}

func (c *apiClient) getJSON(ctx context.Context, path string, dst any) error {
	data, _, err := c.do(ctx, http.MethodGet, path, "", nil, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func (c *apiClient) postJSON(ctx context.Context, path string, payload any, dst any) error {
	var body []byte
	var ct string
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return err
		}
		ct = "application/json"
	}
	data, _, err := c.do(ctx, http.MethodPost, path, ct, body, nil)
	if err != nil {
		return err
	}
	if dst != nil && len(bytes.TrimSpace(data)) > 0 {
		return json.Unmarshal(data, dst)
	}
	return nil
}

// ---- subcommands ----

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var file string
	fs.StringVar(&file, "f", "", "YAML file to validate (- for stdin)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if file == "" && fs.NArg() == 1 {
		file = fs.Arg(0)
	} else if file == "" || (file != "" && fs.NArg() > 0) {
		fmt.Fprintln(stderr, "Usage: blind-compassctl check [-f FILE | FILE]")
		return 2
	}
	data, err := readInput(file, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 1
	}
	cfg, err := store.ParseYAML(data)
	if err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return 1
	}
	if err := store.Validate(cfg); err != nil {
		fmt.Fprintf(stderr, "check: configuration is invalid:\n%v\n", err)
		return 1
	}
	hidden := 0
	_ = cfg.EachSecret(func(_, _ string, s model.Secret) (model.Secret, error) {
		if s.IsRedacted() || s.IsSealed() {
			hidden++
		}
		return s, nil
	})
	if hidden > 0 {
		fmt.Fprintf(stderr, "note: %d redacted or sealed secrets were not checked; they apply only to a daemon that already holds them\n", hidden)
	}
	fmt.Fprintf(stdout, "OK (listeners=%d views=%d zones=%d blocklists=%d rules=%d)\n",
		len(cfg.Listeners), len(cfg.Views), len(cfg.Zones), len(cfg.Blocklists), len(cfg.Rules))
	return 0
}

func cmdConfig(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: blind-compassctl config <export|apply> [flags]")
		return 2
	}
	switch args[0] {
	case "export":
		return cmdConfigExport(args[1:], stdout, stderr)
	case "apply":
		return cmdConfigApply(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "config: unknown subcommand %q (want export or apply)\n", args[0])
		return 2
	}
}

func cmdConfigExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	var secrets, outFile string
	fs.StringVar(&secrets, "secrets", "", "secret export mode (empty = redacted, or 'sealed')")
	fs.StringVar(&outFile, "o", "", "write output to file (mode 0600)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := api.client(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "config export: %v\n", err)
		return 1
	}
	path := "/api/v1/config/export"
	if secrets != "" {
		path += "?secrets=" + url.QueryEscape(secrets)
	}
	data, _, err := client.do(context.Background(), http.MethodGet, path, "", nil, nil)
	if err != nil {
		fmt.Fprintf(stderr, "config export: %v\n", err)
		return 1
	}
	if outFile != "" {
		if err := writePrivateFile(outFile, data); err != nil {
			fmt.Fprintf(stderr, "config export: %v\n", err)
			return 1
		}
		return 0
	}
	_, _ = stdout.Write(data)
	return 0
}

func cmdConfigApply(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	var (
		file     string
		dryRun   bool
		revision int64
	)
	fs.StringVar(&file, "f", "", "YAML file to apply (- for stdin)")
	fs.BoolVar(&dryRun, "dry-run", false, "validate and compute diff without applying")
	fs.Int64Var(&revision, "revision", 0, "optional expected revision (If-Match)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if file == "" && fs.NArg() == 1 {
		file = fs.Arg(0)
	} else if file == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: blind-compassctl config apply -f FILE [--dry-run] [--revision N]")
		return 2
	}
	data, err := readInput(file, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "config apply: %v\n", err)
		return 1
	}
	client, err := api.client(30 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "config apply: %v\n", err)
		return 1
	}
	return applyYAMLRemote(client, data, dryRun, revision, stdout, stderr)
}

func applyYAMLRemote(client *apiClient, data []byte, dryRun bool, revision int64, stdout, stderr io.Writer) int {
	path := "/api/v1/config/apply"
	if dryRun {
		path += "?dry_run=1"
	}
	headers := map[string]string{}
	if revision > 0 {
		headers["If-Match"] = `"` + strconv.FormatInt(revision, 10) + `"`
	}
	resp, _, err := client.do(context.Background(), http.MethodPost, path, "application/yaml", data, headers)
	if err != nil {
		fmt.Fprintf(stderr, "config apply: %v\n", err)
		return 1
	}
	var res model.ApplyResult
	if err := json.Unmarshal(resp, &res); err != nil {
		fmt.Fprintf(stderr, "config apply: decode response: %v\n", err)
		return 1
	}
	if dryRun {
		fmt.Fprintf(stdout, "dry-run: revision=%d changed=%v\n", res.Revision, res.Changed)
	} else {
		fmt.Fprintf(stdout, "applied: revision=%d changed=%v\n", res.Revision, res.Changed)
	}
	for _, ch := range res.Changes {
		fmt.Fprintf(stdout, "  - %s\n", ch)
	}
	return 0
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	var (
		sitePath     string
		zoneDir      string
		corefilePath string
		adguardPath  string
		dryRun       bool
		outFile      string
		apply        bool
	)
	fs.StringVar(&sitePath, "site", "", "path to a site.yml inventory")
	fs.StringVar(&zoneDir, "zone-dir", "", "directory containing BIND db.* zone files")
	fs.StringVar(&corefilePath, "corefile", "", "path to CoreDNS Corefile")
	fs.StringVar(&adguardPath, "adguard", "", "path to AdGuardHome.yaml")
	fs.BoolVar(&dryRun, "dry-run", false, "print generated YAML to stdout without writing or applying")
	fs.StringVar(&outFile, "o", "", "write generated YAML to FILE with mode 0600")
	fs.BoolVar(&apply, "apply", false, "apply generated YAML directly to the running daemon")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if outFile != "" && apply {
		fmt.Fprintln(stderr, "import: -o and --apply cannot be combined")
		return 2
	}
	if dryRun && outFile != "" {
		fmt.Fprintln(stderr, "import: --dry-run and -o cannot be combined")
		return 2
	}

	cfg, warnings, err := ikelos.Import(ikelos.Options{
		SitePath:     sitePath,
		ZoneDir:      zoneDir,
		CorefilePath: corefilePath,
		AdGuardPath:  adguardPath,
	})
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return 1
	}

	// Imported secrets reach only the private file or the daemon, never stdout.
	var data []byte
	if outFile != "" || apply {
		data, err = store.ExportPlaintextYAML(cfg)
	} else {
		data, err = store.ExportYAML(cfg, store.Redacted)
	}
	if err != nil {
		fmt.Fprintf(stderr, "import: render YAML: %v\n", err)
		return 1
	}

	switch {
	case apply:
		client, err := api.client(30 * time.Second)
		if err != nil {
			fmt.Fprintf(stderr, "import: %v\n", err)
			return 1
		}
		return applyYAMLRemote(client, data, dryRun, 0, stdout, stderr)
	case outFile != "":
		if err := writePrivateFile(outFile, data); err != nil {
			fmt.Fprintf(stderr, "import: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "wrote %s (0600)\n", outFile)
		return 0
	default:
		_, _ = stdout.Write(data)
		return 0
	}
}

func cmdBench(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := api.client(2 * time.Minute)
	if err != nil {
		fmt.Fprintf(stderr, "bench: %v\n", err)
		return 1
	}
	var st model.UpstreamStatus
	if err := client.postJSON(context.Background(), "/api/v1/upstream/rebenchmark", nil, &st); err != nil {
		fmt.Fprintf(stderr, "bench: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Upstream mode: %s (%d routes)\n", st.Hops, len(st.Routes))
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TUNNEL\tRELAY\tRESOLVER\tPROTO\tSTATE\tEWMA_MS\tLOSS%\tDNSSEC\tREASON")
	for _, r := range st.Routes {
		relay := r.Relay
		if relay == "" {
			relay = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%.1f\t%.1f\t%v\t%s\n",
			r.TunnelName, relay, r.Resolver, r.Protocol, r.State, r.EWMAMillis, r.LossPercent, r.DNSSEC, r.Reason)
	}
	_ = tw.Flush()
	return 0
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "output raw JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := api.client(15 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	ctx := context.Background()
	var (
		daemon model.DaemonStatus
		egress model.EgressStatus
		up     model.UpstreamStatus
		cs     model.CacheStats
	)
	if err := client.getJSON(ctx, "/api/v1/status", &daemon); err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	if err := client.getJSON(ctx, "/api/v1/egress", &egress); err != nil {
		fmt.Fprintf(stderr, "status: egress: %v\n", err)
		return 1
	}
	if err := client.getJSON(ctx, "/api/v1/upstream", &up); err != nil {
		fmt.Fprintf(stderr, "status: upstream: %v\n", err)
		return 1
	}
	if err := client.getJSON(ctx, "/api/v1/cache", &cs); err != nil {
		fmt.Fprintf(stderr, "status: cache: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"daemon":   daemon,
			"egress":   egress,
			"upstream": up,
			"cache":    cs,
		})
		return 0
	}
	fmt.Fprintf(stdout, "Version:       %s\n", daemon.Version)
	fmt.Fprintf(stdout, "Revision:      store=%d active=%d\n", daemon.Revision, daemon.ActiveRevision)
	if daemon.ConfigError != "" {
		fmt.Fprintf(stdout, "ConfigError:   %s\n", daemon.ConfigError)
	}
	fmt.Fprintf(stdout, "DirectEgress:  %v\n", daemon.DirectEgress)
	fmt.Fprintf(stdout, "Egress:        mode=%s healthy=%v rotations=%d tunnels=%d\n",
		egress.Mode, egress.Healthy, egress.Rotations, len(egress.Tunnels))
	for _, t := range egress.Tunnels {
		fmt.Fprintf(stdout, "  tunnel %s (%s): state=%s rtt=%.1fms in_flight=%d\n",
			t.Name, t.ID, t.State, t.RTTMillis, t.InFlight)
	}
	activeRoutes := 0
	for _, r := range up.Routes {
		if r.State == "active" {
			activeRoutes++
		}
	}
	fmt.Fprintf(stdout, "Upstream:      mode=%s active_routes=%d total_routes=%d\n", up.Hops, activeRoutes, len(up.Routes))
	fmt.Fprintf(stdout, "Cache:         entries=%d hits=%d stale=%d misses=%d\n", cs.Entries, cs.Hits, cs.StaleHits, cs.Misses)
	fmt.Fprintf(stdout, "Listeners:     %d\n", len(daemon.Listeners))
	for _, l := range daemon.Listeners {
		state := "stopped"
		if l.Running {
			state = "running"
		}
		if l.Error != "" {
			fmt.Fprintf(stdout, "  %s (%s %s): %s (%s)\n", l.Name, l.Protocol, l.Address, state, l.Error)
		} else {
			fmt.Fprintf(stdout, "  %s (%s %s): %s\n", l.Name, l.Protocol, l.Address, state)
		}
	}
	return 0
}

func cmdRotate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := api.client(2 * time.Minute)
	if err != nil {
		fmt.Fprintf(stderr, "rotate: %v\n", err)
		return 1
	}
	var st model.EgressStatus
	if err := client.postJSON(context.Background(), "/api/v1/egress/rotate", nil, &st); err != nil {
		fmt.Fprintf(stderr, "rotate: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "rotated: healthy=%v rotations=%d\n", st.Healthy, st.Rotations)
	for _, t := range st.Tunnels {
		fmt.Fprintf(stdout, "  %s (%s): state=%s rtt=%.1fms\n", t.Name, t.ID, t.State, t.RTTMillis)
	}
	return 0
}

func cmdHA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "status" {
		fmt.Fprintln(stderr, "Usage: blind-compassctl ha status [flags]")
		return 2
	}
	fs := flag.NewFlagSet("ha status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	api.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	client, err := api.client(15 * time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "ha status: %v\n", err)
		return 1
	}
	var st model.HAStatus
	if err := client.getJSON(context.Background(), "/api/v1/ha", &st); err != nil {
		fmt.Fprintf(stderr, "ha status: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Mode:             %s\n", st.Mode)
	fmt.Fprintf(stdout, "Connected:        %v\n", st.Connected)
	if st.PrimaryRevision > 0 {
		fmt.Fprintf(stdout, "PrimaryRevision:  %d\n", st.PrimaryRevision)
	}
	if !st.LastSync.IsZero() {
		fmt.Fprintf(stdout, "LastSync:         %s\n", st.LastSync.Format(time.RFC3339))
	}
	if st.LastError != "" {
		fmt.Fprintf(stdout, "LastError:        %s\n", st.LastError)
	}
	if len(st.Peers) > 0 {
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "PEER\tREVISION\tLAST_SEEN")
		for _, p := range st.Peers {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", p.Address, p.Revision, p.LastSeen.Format(time.RFC3339))
		}
		_ = tw.Flush()
	}
	return 0
}

func cmdHashPassword(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hash-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxPassword+4))
	if err != nil {
		fmt.Fprintf(stderr, "hash-password: read stdin: %v\n", err)
		return 1
	}
	defer clear(raw)
	pw := bytes.TrimRight(raw, "\r\n")
	if len(pw) < minPassword || len(pw) > maxPassword {
		fmt.Fprintf(stderr, "hash-password: password must be %d to %d characters\n", minPassword, maxPassword)
		return 1
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		fmt.Fprintf(stderr, "hash-password: rand: %v\n", err)
		return 1
	}
	key := argon2.IDKey(pw, salt, argonTime, argonMemory, argonThreads, 32)
	defer clear(key)
	enc := base64.RawStdEncoding.EncodeToString
	fmt.Fprintf(stdout, "$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s\n", argonMemory, argonTime, argonThreads, enc(salt), enc(key))
	return 0
}

func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
