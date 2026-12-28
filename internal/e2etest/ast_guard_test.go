package e2etest

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestZeroLeakASTGuard parses every non-test Go source file in the repository
// and fails if any forbidden host-network or process-execution API is used
// outside an explicit allow-list.
func TestZeroLeakASTGuard(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}

	// Explicit allow-list of relative file paths (slash-separated) that are
	// permitted specific host-network APIs, with the exact symbols allowed.
	allowList := map[string]map[string]bool{
		// Host direct egress behind explicit --allow-direct-egress CLI flag only.
		"internal/vpn/direct.go": {
			"net.Dialer": true,
		},
		// Tailscale localapi over a local Unix domain socket only.
		"internal/tlsmanager/tailscale.go": {
			"net.Dialer": true,
		},
		// OIDC uses only configured IPs and locally resolved names.
		"internal/oidc/client.go": {"net.Dialer": true},
		// Dedicated HA management-plane HTTPS replication client.
		"internal/ha/secondary.go": {
			"net.Dialer": true,
		},
		// Dedicated host-network client for the Lookup Archive's IP literal.
		"internal/archive/client.go": {
			"net.Dialer": true,
		},
		// Dedicated host-network client for the self-hosted Assistant model API.
		"internal/assistant/client.go": {
			"net.Dialer": true,
		},
		// Private client PTR queries to a configured IP literal (ADR 0004).
		"internal/dns/reverse/client.go": {
			"net.Dialer": true,
		},
		// Standalone CLI talking to the daemon control REST API.
		"cmd/blind-compassctl/main.go": {
			"net.Dialer": true,
		},
		// Defensive guard that explicitly rejects http.DefaultTransport.
		"internal/tunnelhttp/check.go": {
			"http.DefaultTransport": true,
		},
		// Uses dns.Client.ExchangeWithConnContext strictly over a pre-dialed
		// TunnelDial connection (never calls dns.Client.Exchange/Dial).
		"internal/tlsmanager/providers.go": {
			"dns.Client": true,
		},
	}

	forbiddenImports := map[string]bool{
		"os/exec": true,
	}

	// Forbidden pkg.Symbol references keyed by canonical import path.
	forbiddenSymbols := map[string]map[string]bool{
		"net": {
			"Dial":            true,
			"DialTimeout":     true,
			"DialIP":          true,
			"DialTCP":         true,
			"DialUDP":         true,
			"DialUnix":        true,
			"Dialer":          true,
			"LookupHost":      true,
			"LookupIP":        true,
			"LookupAddr":      true,
			"LookupCNAME":     true,
			"LookupMX":        true,
			"LookupNS":        true,
			"LookupSRV":       true,
			"LookupTXT":       true,
			"LookupPort":      true,
			"DefaultResolver": true,
			"Resolver":        true,
		},
		"net/http": {
			"DefaultClient":    true,
			"DefaultTransport": true,
			"Get":              true,
			"Post":             true,
			"PostForm":         true,
			"Head":             true,
		},
		"github.com/miekg/dns": {
			"Client":          true,
			"Exchange":        true,
			"ExchangeContext": true,
			"Dial":            true,
			"DialTimeout":     true,
			"DialWithTLS":     true,
		},
		"syscall": {
			"Socket": true,
		},
		"golang.org/x/sys/unix": {
			"Socket": true,
		},
	}

	fset := token.NewFileSet()
	var violations []string
	var scanned int

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			// Like the go tool, ignore hidden directories: CI keeps its module cache in one.
			if (path != root && strings.HasPrefix(name, ".")) || name == "node_modules" || name == "bin" || name == "testdata" || name == "web" {
				return filepath.SkipDir
			}
			// Test helper packages and devserver are not production daemon code.
			relDir, _ := filepath.Rel(root, path)
			relDir = filepath.ToSlash(relDir)
			switch relDir {
			case "internal/vpn/vpntest", "internal/upstream/upstreamtest",
				"internal/server/servertest", "internal/server/devserver":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		scanned++

		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}

		// Map local import identifier -> canonical import path.
		imports := make(map[string]string)
		for _, imp := range file.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if forbiddenImports[impPath] {
				pos := fset.Position(imp.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden import %q", rel, pos.Line, impPath))
			}
			var alias string
			if imp.Name != nil {
				alias = imp.Name.Name
			} else {
				parts := strings.Split(impPath, "/")
				alias = parts[len(parts)-1]
			}
			imports[alias] = impPath
		}

		allowed := allowList[rel]
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			impPath, ok := imports[id.Name]
			if !ok {
				return true
			}
			if forbiddenSymbols[impPath][sel.Sel.Name] {
				key := filepath.Base(impPath) + "." + sel.Sel.Name
				if !allowed[key] {
					pos := fset.Position(sel.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: forbidden host-network reference %s.%s", rel, pos.Line, impPath, sel.Sel.Name))
				}
			}
			return true
		})

		// Extra verification for internal/tlsmanager/providers.go: ensure
		// dns.Client is never used with Exchange, ExchangeContext, or Dial.
		if rel == "internal/tlsmanager/providers.go" {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Exchange", "ExchangeContext", "Dial", "DialTimeout", "DialWithTLS":
						pos := fset.Position(sel.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: forbidden dns.Client host-network method .%s()", rel, pos.Line, sel.Sel.Name))
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if scanned < 30 {
		t.Fatalf("unexpectedly scanned only %d Go files", scanned)
	}
	if len(violations) > 0 {
		t.Fatalf("zero-leak AST guard found %d violation(s):\n%s", len(violations), strings.Join(violations, "\n"))
	}
	t.Logf("AST guard verified %d production Go files with 0 violations", scanned)
}

// assertOnlyLoopbackSockets inspects /proc/self/fd and /proc/self/net/{tcp,tcp6,udp,udp6}
// to prove that this process holds no sockets connected to or bound to any
// non-loopback external IP address during an outage.
func assertOnlyLoopbackSockets(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	inodes := make(map[string]bool)
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil {
			continue
		}
		if rest, ok := strings.CutPrefix(target, "socket:["); ok && strings.HasSuffix(rest, "]") {
			inodes[strings.TrimSuffix(rest, "]")] = true
		}
	}

	tables := []struct {
		path string
		v6   bool
	}{
		{"/proc/self/net/udp", false},
		{"/proc/self/net/udp6", true},
		{"/proc/self/net/tcp", false},
		{"/proc/self/net/tcp6", true},
	}

	checked := 0
	for _, tbl := range tables {
		f, err := os.Open(tbl.path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		// Skip header line.
		sc.Scan()
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 {
				continue
			}
			inode := fields[9]
			if !inodes[inode] {
				continue
			}
			checked++
			localIP, localPort, err1 := parseProcAddr(fields[1], tbl.v6)
			remoteIP, remotePort, err2 := parseProcAddr(fields[2], tbl.v6)
			if err1 != nil || err2 != nil {
				continue
			}
			if !isAllowedTestAddr(localIP) {
				t.Errorf("%s inode=%s has non-loopback local addr %s:%d", tbl.path, inode, localIP, localPort)
			}
			if remotePort != 0 && !isAllowedTestAddr(remoteIP) {
				t.Errorf("%s inode=%s has non-loopback remote addr %s:%d", tbl.path, inode, remoteIP, remotePort)
			}
		}
		_ = f.Close()
	}
	if checked == 0 {
		t.Fatalf("expected to inspect at least one open socket in /proc/self/net")
	}
}

func isAllowedTestAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsUnspecified() || ip.IsLoopback()
}

func parseProcAddr(field string, v6 bool) (netip.Addr, uint16, error) {
	addrHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("bad addr %q", field)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	if !v6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, fmt.Errorf("bad v4 len %d", len(raw))
		}
		// /proc/net/udp stores IPv4 in host byte order (little-endian on x86_64/arm64).
		return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), uint16(port), nil
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, fmt.Errorf("bad v6 len %d", len(raw))
	}
	// /proc/net/udp6 stores four 32-bit words in host byte order.
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return netip.AddrFrom16(b), uint16(port), nil
}
