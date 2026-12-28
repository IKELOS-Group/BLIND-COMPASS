package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"blind-compass/internal/backup"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
)

const backupsAPI = "/api/v1/backups"

type backupCommand struct {
	name, dataDir, input, output string
	password                     string
	data                         []byte
	options                      model.BackupCreateOptions
}

func cmdBackup(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = "Usage: blind-compassctl backup <create|verify|restore|list> [flags]"
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	cmd := backupCommand{name: args[0], options: model.BackupCreateOptions{Kind: model.BackupKindManual, AppVersion: version}}
	switch cmd.name {
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, usage)
		return 0
	case "create", "verify", "restore", "list":
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}

	fs := flag.NewFlagSet("backup "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var api apiFlags
	if cmd.name != "verify" {
		dir := os.Getenv("BLIND_COMPASS_DATA_DIR")
		if dir == "" {
			dir = "/var/lib/blind-compass"
		}
		fs.StringVar(&cmd.dataDir, "data-dir", dir, "daemon data directory (env BLIND_COMPASS_DATA_DIR)")
		api.register(fs)
	}
	var passwordStdin, preUpgrade bool
	var passwordFile string
	if cmd.name != "list" {
		fs.BoolVar(&passwordStdin, "password-stdin", false, "read the backup password from the first line of stdin")
		fs.StringVar(&passwordFile, "password-file", "", "read the backup password from FILE")
	}
	switch cmd.name {
	case "create":
		fs.BoolVar(&preUpgrade, "pre-upgrade", false, "create a pre-upgrade backup in the node's backups directory")
		fs.StringVar(&cmd.output, "o", "", "export a manual backup to FILE with mode 0600")
		fs.BoolVar(&cmd.options.IncludeQueryHistory, "include-query-history", false, "include persistent query history")
	case "verify", "restore":
		fs.StringVar(&cmd.input, "f", "", "encrypted backup FILE")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	var remoteFlag, passwordFileSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url", "token-file":
			remoteFlag = true
		case "password-file":
			passwordFileSet = true
		}
	})
	if fs.NArg() != 0 || (passwordStdin && passwordFileSet) || (passwordFileSet && passwordFile == "") {
		fmt.Fprintln(stderr, "backup: invalid arguments; use --help for options")
		return 2
	}
	if (cmd.name == "verify" || cmd.name == "restore") && cmd.input == "" {
		fmt.Fprintln(stderr, "backup: -f FILE is required")
		return 2
	}
	if preUpgrade {
		cmd.options.Kind = model.BackupKindPreUpgrade
	}
	if cmd.name != "list" {
		var err error
		cmd.password, err = readBackupPassword(stdin, passwordStdin, passwordFile)
		if err != nil {
			fmt.Fprintf(stderr, "backup: %v\n", err)
			return 1
		}
		if validate := cmd.password != "" || !preUpgrade; validate && (len(cmd.password) < minPassword || len(cmd.password) > maxPassword) {
			if cmd.password == "" {
				fmt.Fprintln(stderr, "backup: a backup password is required")
			} else {
				fmt.Fprintf(stderr, "backup: password must be between %d and %d bytes\n", minPassword, maxPassword)
			}
			return 1
		}
	}

	if cmd.input != "" {
		var err error
		cmd.data, err = os.ReadFile(cmd.input)
		if err != nil {
			fmt.Fprintf(stderr, "backup: %v\n", err)
			return 1
		}
	}
	ctx := context.Background()
	var err error
	switch {
	case cmd.name == "verify":
		var summary model.BackupSummary
		summary, err = backup.Verify(cmd.data, cmd.password)
		if err == nil {
			printBackupSummary(stdout, summary)
		}
	case remoteFlag || strings.TrimSpace(os.Getenv("BLIND_COMPASS_TOKEN")) != "":
		var client *apiClient
		client, err = api.client(2 * time.Minute)
		if err == nil {
			err = cmd.remote(ctx, client, stdout, stderr)
		}
	default:
		err = cmd.local(ctx, stdout, stderr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "backup %s: %v\n", cmd.name, err)
		return 1
	}
	return 0
}

func readBackupPassword(stdin io.Reader, fromStdin bool, path string) (string, error) {
	if !fromStdin && path == "" {
		return os.Getenv("BLIND_COMPASS_BACKUP_PASSWORD"), nil
	}
	const inputLimit = 4 * maxPassword
	var data []byte
	var err error
	if fromStdin {
		data, err = bufio.NewReader(io.LimitReader(stdin, inputLimit+1)).ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
	} else {
		file, openErr := os.Open(path)
		if openErr != nil {
			return "", fmt.Errorf("open password file: %w", openErr)
		}
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, inputLimit+1))
	}
	defer clear(data)
	if err != nil {
		return "", errors.New("cannot read backup password")
	}
	if len(data) > inputLimit {
		return "", errors.New("backup password input is too long")
	}
	password := strings.TrimSpace(string(data))
	if password == "" {
		return "", errors.New("backup password input is empty")
	}
	return password, nil
}

func (cmd backupCommand) local(ctx context.Context, stdout, stderr io.Writer) error {
	if cmd.name == "restore" {
		// Opening a clean node creates its vault and database.
		if _, err := backup.Verify(cmd.data, cmd.password); err != nil {
			return err
		}
		if err := os.MkdirAll(cmd.dataDir, 0700); err != nil {
			return err
		}
	}
	v, err := vault.Open(filepath.Join(cmd.dataDir, "vault.key"))
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cmd.dataDir, "blind-compass.db"), v)
	if err != nil {
		return err
	}
	defer st.Close()
	switch {
	case cmd.name == "restore":
		result, err := backup.Restore(ctx, cmd.dataDir, st, v, cmd.data, cmd.password)
		if err == nil {
			printBackupRestore(stdout, stderr, result)
		}
		return err
	case cmd.name == "create" && cmd.output != "" && cmd.options.Kind == model.BackupKindManual:
		data, _, err := backup.Create(ctx, cmd.dataDir, st, v, cmd.password, cmd.options)
		if err != nil {
			return err
		}
		return saveBackupExport(stdout, cmd.output, data)
	}

	manager, err := backup.NewManager(backup.Options{DataDir: cmd.dataDir, Store: st, Vault: v, AppVersion: version})
	if err != nil {
		return err
	}
	if cmd.name == "list" {
		result, err := manager.Overview(ctx)
		if err == nil {
			printBackupList(stdout, result)
		}
		return err
	}
	result, err := manager.CreateLocal(ctx, cmd.password, cmd.options)
	if err == nil {
		fmt.Fprintln(stdout, filepath.Join(cmd.dataDir, "backups", result.File.Filename))
	}
	return err
}

func (cmd backupCommand) remote(ctx context.Context, client *apiClient, stdout, stderr io.Writer) error {
	// A redirected backup POST could disclose its password to another endpoint.
	client.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch {
	case cmd.name == "list":
		var overview model.BackupsOverview
		if err := client.getJSON(ctx, backupsAPI, &overview); err != nil {
			return err
		}
		printBackupList(stdout, overview)
	case cmd.name == "restore":
		req := struct {
			Password string `json:"password"`
			Backup   string `json:"backup"`
		}{Password: cmd.password, Backup: string(cmd.data)}
		var result model.BackupRestoreResult
		if err := client.postJSON(ctx, backupsAPI+"/restore", req, &result); err != nil {
			return errors.New("daemon could not restore the backup")
		}
		printBackupRestore(stdout, stderr, result)
	default:
		req := struct {
			Password            string `json:"password,omitempty"`
			Kind                string `json:"kind"`
			IncludeQueryHistory bool   `json:"include_query_history"`
		}{cmd.password, cmd.options.Kind, cmd.options.IncludeQueryHistory}
		if cmd.output != "" && cmd.options.Kind == model.BackupKindManual {
			data, err := remoteBackupExport(ctx, client, req)
			if err != nil {
				return err
			}
			return saveBackupExport(stdout, cmd.output, data)
		}
		var result model.BackupLocalCreateResult
		if err := client.postJSON(ctx, backupsAPI+"/create-local", req, &result); err != nil {
			if cmd.password == "" {
				return err
			}
			return errors.New("daemon could not create the backup")
		}
		fmt.Fprintf(stdout, "Created on daemon: backups/%s\n", result.File.Filename)
	}
	return nil
}

// A backup can exceed the shared API client's 16 MiB response limit.
func remoteBackupExport(ctx context.Context, client *apiClient, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+backupsAPI+"/export", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not build backup export request")
	}
	req.Header.Set("Authorization", "Bearer "+client.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.http.Do(req)
	if err != nil {
		return nil, errors.New("daemon could not export the backup")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("daemon could not export the backup (HTTP %d)", resp.StatusCode)
	}
	var result model.BackupExportResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.Backup == "" {
		return nil, errors.New("daemon returned an invalid backup export")
	}
	return []byte(result.Backup), nil
}

func saveBackupExport(stdout io.Writer, path string, data []byte) error {
	if err := writePrivateFile(path, data); err != nil {
		return err
	}
	fmt.Fprintln(stdout, path)
	return nil
}

func printBackupSummary(w io.Writer, s model.BackupSummary) {
	fmt.Fprintf(w, "Verified %s backup created %s (app %s, format %d)\n", s.Kind, s.CreatedAt.Format(time.RFC3339), s.AppVersion, s.FormatVersion)
	fmt.Fprintf(w, "Site: %s | Users: %d | Realms: %d | VPN profiles: %d | Zones: %d | Rules: %d | Includes query history: %t\n",
		s.SiteName, s.UsersCount, s.RealmsCount, s.VPNProfilesCount, s.ZonesCount, s.RulesCount, s.IncludesQueryHistory)
}

func printBackupList(w io.Writer, overview model.BackupsOverview) {
	if len(overview.Files) == 0 {
		fmt.Fprintln(w, "No local backups.")
	}
	for _, f := range overview.Files {
		fmt.Fprintf(w, "%s\t%s\t%d bytes\n", f.Filename, f.CreatedAt.Format(time.RFC3339), f.SizeBytes)
	}
}

func printBackupRestore(stdout, stderr io.Writer, result model.BackupRestoreResult) {
	fmt.Fprintf(stdout, "Restored %s backup at configuration revision %d\n", result.Summary.Kind, result.Revision)
	for _, warning := range result.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
}
