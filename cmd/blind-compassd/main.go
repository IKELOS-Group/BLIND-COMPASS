// Command blind-compassd runs the IKELOS Blind Compass zero-leak DNS daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"blind-compass/internal/app"
	"blind-compass/internal/homelan"
	"blind-compass/internal/model"
)

var version = "dev"

// detectInterfaces allows unit tests to supply deterministic host interfaces.
var detectInterfaces = homelan.HostInterfaces

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}

	defaultDataDir := "/var/lib/blind-compass"
	if env := strings.TrimSpace(os.Getenv("BLIND_COMPASS_DATA_DIR")); env != "" {
		defaultDataDir = env
	}

	fs := flag.NewFlagSet("blind-compassd", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dataDir           string
		controlAddr       string
		homeLANSpec       string
		configPath        string
		allowDirectEgress bool
		showVersion       bool
		logLevel          string
		allowedHosts      []string
	)
	fs.StringVar(&dataDir, "data-dir", defaultDataDir, "directory for vault key, SQLite database, and zones (env BLIND_COMPASS_DATA_DIR)")
	fs.StringVar(&controlAddr, "control-addr", "127.0.0.1:8053", "control HTTP/API listen address (non-loopback requires TLS)")
	fs.StringVar(&homeLANSpec, "home-lan", "", "enable direct LAN HTTPS console on port 8053 ('auto' or explicit LAN IPv4 address)")
	fs.Func("allowed-host", "extra host `name` for the UI and API, served by a reverse proxy on this machine (repeatable)", func(name string) error {
		if name == "" || strings.ContainsAny(name, "/:* ") {
			return errors.New("must be a plain host name without scheme, port or wildcard")
		}
		allowedHosts = append(allowedHosts, name)
		return nil
	})
	fs.StringVar(&configPath, "config", "", "optional YAML configuration file to apply at startup")
	fs.BoolVar(&allowDirectEgress, "allow-direct-egress", false, "allow host-network DNS egress when no VPN tunnel is up (CLI flag only; weakens privacy)")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.StringVar(&logLevel, "log-level", "info", "log level: debug, info, warn, error")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: blind-compassd [serve] [flags]\n\n%s (%s)\n\nFlags:\n", model.FullProductName, version)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "blind-compassd: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if showVersion {
		fmt.Fprintf(stdout, "blind-compassd %s (%s)\n", version, model.FullProductName)
		return 0
	}

	var controlAddrSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "control-addr" {
			controlAddrSet = true
		}
	})

	level, err := parseLogLevel(logLevel)
	if err != nil {
		fmt.Fprintf(stderr, "blind-compassd: %v\n", err)
		return 2
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	var homeLAN *app.HomeLANOptions
	if strings.TrimSpace(homeLANSpec) != "" {
		candidates, err := detectInterfaces()
		if err != nil {
			fmt.Fprintf(stderr, "blind-compassd: inspect network interfaces for --home-lan: %v\n", err)
			return 1
		}
		sel, err := homelan.Resolve(homeLANSpec, candidates)
		if err != nil {
			fmt.Fprintf(stderr, "blind-compassd: %v\n", err)
			return 1
		}
		port := uint16(8053)
		if controlAddrSet {
			ap, err := netip.ParseAddrPort(controlAddr)
			if err != nil || ap.Addr() != sel.IP {
				fmt.Fprintf(stderr, "blind-compassd: --control-addr %q conflicts with --home-lan %s\n", controlAddr, sel.IP)
				return 2
			}
			port = ap.Port()
		}
		controlAddr = netip.AddrPortFrom(sel.IP, port).String()
		homeLAN = &app.HomeLANOptions{
			IP:        sel.IP,
			Subnet:    sel.Subnet,
			Interface: sel.Interface,
		}
	}

	logger.Info("starting "+model.FullProductName, "version", version)

	if allowDirectEgress {
		fmt.Fprintln(stderr, "WARNING: --allow-direct-egress is enabled! When no VPN tunnel is available, upstream DNS queries will leave directly over the host network.")
		logger.Warn("direct host egress allowed by CLI flag (--allow-direct-egress)")
	}

	a, err := app.New(app.Options{
		DataDir:          dataDir,
		Startup:          model.StartupOptions{AllowDirectEgress: allowDirectEgress},
		ControlAddr:      controlAddr,
		HomeLAN:          homeLAN,
		AllowedHosts:     allowedHosts,
		Version:          version,
		Logger:           logger,
		SetupTokenWriter: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "blind-compassd: startup failed: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if configPath != "" {
		applyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res, err := a.ApplyConfigFile(applyCtx, configPath)
		cancel()
		if err != nil {
			_ = a.Close()
			fmt.Fprintf(stderr, "blind-compassd: apply --config %s: %v\n", configPath, err)
			return 1
		}
		logger.Info("applied startup config", "revision", res.Revision, "changed", res.Changed)
	}

	if err := a.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "blind-compassd: %v\n", err)
		return 1
	}
	return 0
}

func parseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unknown --log-level %q (want debug, info, warn, or error)", s)
	}
}
