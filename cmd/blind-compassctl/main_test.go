package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCtlHashPassword(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"hash-password"}, strings.NewReader("correct-horse-battery\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("hash-password exit=%d stderr=%s", code, errBuf.String())
	}
	hash := strings.TrimSpace(out.String())
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected argon2id hash: %q", hash)
	}

	// Short password rejected.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"hash-password"}, strings.NewReader("short\n"), &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit for short password")
	}
}

func TestCtlUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"bogus"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
}

// The imported admin hash must survive into the private file, which then has
// to pass check, and must never be printed.
func TestCtlImportCarriesSecretsOnlyInPrivateFile(t *testing.T) {
	const dir = "../../testdata/ikelos/"
	file := filepath.Join(t.TempDir(), "out.yml")
	base := []string{"import", "--site", dir + "site.yml", "--zone-dir", dir + "zones",
		"--corefile", dir + "Corefile", "--adguard", dir + "AdGuardHome.yaml"}
	var out, errBuf bytes.Buffer
	if code := run(append(base, "-o", file), nil, &out, &errBuf); code != 0 {
		t.Fatalf("import: %s", errBuf.String())
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`password_hash: "$2`)) || bytes.Contains(data, []byte("<redacted>")) {
		t.Fatal("private file lacks the imported hash")
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if strings.Contains(out.String()+errBuf.String(), "$2") {
		t.Fatal("hash printed")
	}
	if code := run([]string{"check", "-f", file}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("check: %s", errBuf.String())
	}

	out.Reset()
	if code := run(append(base, "--dry-run"), nil, &out, &errBuf); code != 0 {
		t.Fatalf("dry run: %s", errBuf.String())
	}
	if strings.Contains(out.String(), "$2") || !strings.Contains(out.String(), "<redacted>") {
		t.Fatal("dry run must redact secrets")
	}
	if code := run([]string{"check", "-f", "-"}, &out, &errBuf, &errBuf); code != 0 {
		t.Fatalf("check of redacted YAML: %s", errBuf.String())
	}
}

func TestSetupTokenCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "setup-token"), []byte("fixture-setup-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"setup-token", "--data-dir", dir}, strings.NewReader(""), &out, &stderr); code != 0 || out.String() != "fixture-setup-token\n" {
		t.Fatalf("setup-token exit %d, stderr %s", code, stderr.String())
	}
}
