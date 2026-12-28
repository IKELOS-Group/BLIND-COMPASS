# Backups and recovery

Blind Compass creates **portable, password-protected encrypted backups** (`.bcbak`) that restore on a clean replacement machine with only the backup file and its password — the original host's `vault.key` is **not** needed.

> **Do not commit backups or secrets to Git.** Store downloaded `.bcbak` files and backup passwords securely offline or in your password manager. A lost password cannot be recovered.

## What is included

- Configuration (including **Views**, listeners, blocking, **Protections**, VPN pools, **Mullvad** settings, and **Custom rules**)
- Local accounts, **Realms**, API tokens, SCIM directory state, and onboarding state
- Local **Zones** and referenced zone files (`zones/`)
- **Blocklists** and local `file://` list files (`lists/`)
- **Query History:** Excluded by default (opt in only if you also want persisted `logs/queries.jsonl`)

## Comparing recovery options

| Method | Includes secrets? | Restores on a **new** machine? | Notes |
| --- | --- | --- | --- |
| **Portable encrypted Backup (`.bcbak`)** | Yes | **Yes** — only file + password needed | Recommended; use **Download backup** for one-time copies |
| **Redacted YAML export** | No (`<redacted>`) | Only if you re-enter every secret | Useful for inspecting configuration structure |
| **Sealed YAML export** (`--secrets sealed`) | Yes (host `vault.key`) | **No** — requires the original `vault.key` | Not a portable backup |
| **Full data directory copy** | Yes (`vault.key` + `blind-compass.db`) | Yes, if stopped first and `vault.key` is kept | Manual volume-level copy |

## One-time backup (recommended: console download)

1. Open **System -> Backups & recovery** in the web console.
2. Under **Download portable encrypted backup**, enter and repeat a password (**minimum 10 characters**).
3. Leave **Include persistent query history** unchecked unless you explicitly want it.
4. Click **Download backup** to save the `.bcbak` file to your computer.

## Pre-upgrade and scheduled local backups

Under **System -> Backups & recovery**:

- **Pre-upgrade backup:** Enter a password (or leave blank if a schedule password is already saved) and click **Create pre-upgrade backup**, or run from the Compose project directory on the Docker host:

  ```bash
  read -rs -p "Backup password: " password && printf '%s\n' "$password" |
    docker compose exec -T blind-compass blind-compassctl backup create --pre-upgrade --password-stdin
  unset password
  ```

  Run the example in Bash. It hides what you type and passes the password through standard input.

  Local backups are stored under `backups/` inside `/var/lib/blind-compass` and can be downloaded or removed from the table.

- **Local backup schedule:** Enable **Back up on a schedule**, choose **Daily** (`24h`), **Weekly** (`168h`), or a **Custom** interval (e.g. `72h`), set **Backups to keep**, enter a write-only **Schedule encryption password**, and click **Save schedule**.

*(Note: Backups stored inside the same Docker volume protect against bad config changes, not host disk failure — download a copy off the Node before major upgrades.)*

## Verify integrity and restore

### On a new installation

1. Leave the old machine offline if you are reusing its address or VPN keys. Start the replacement with the [quickstart](../getting-started/quickstart.md) and verify its **new** certificate fingerprint.
2. On **First-run setup**, expand **Restore from a portable encrypted backup**. You can skip creating a temporary administrator.
3. Enter the **new** installation’s one-time setup token. Choose the saved `.bcbak` file, enter its backup password and select **Restore backup**.
4. Sign in with an account from the backup. Check the restored LAN address, allowed networks and VPN settings before directing any devices to this machine. Run the [one-device test](../getting-started/quickstart.md#6-test-one-device).

If the saved configuration has no administrator or sign-in provider, create an administrator on the new machine first and use the signed-in recovery screen.

### On a running installation

1. Save a separate backup of the current settings before replacing them.
2. Open **System -> Backups & recovery** -> **Verify integrity & restore**.
3. Select the `.bcbak` file, enter its password, and click **Verify integrity**.
4. Review the summary (created time, version, accounts, Realms, VPN profiles, Mullvad, zones, custom rules, blocklists, query history).
5. Click **Restore this backup** and confirm. Restoring replaces active configuration and accounts; you will sign in again using an account from the backup.

### From the CLI (`blind-compassctl backup`)

To verify a downloaded backup on a computer with `blind-compassctl` installed, run this in Bash from the directory containing the file. Replace `home.bcbak` with its filename. Verification works offline.

```bash
read -rs -p "Backup password: " password && printf '%s\n' "$password" |
  blind-compassctl backup verify -f home.bcbak --password-stdin
unset password
```

For a native offline restore, stop the daemon first. Run as the service account and use the actual data directory and a password file readable only by that account.

```sh
blind-compassctl backup restore --data-dir /var/lib/blind-compass -f home.bcbak --password-file /path/to/private-password-file
```

Restart the daemon and verify sign-in and DNS. For a running Compose installation, use the console to restore. You can list backups on its volume with `docker compose exec blind-compass blind-compassctl backup list`. Files on your host are only visible inside the container if explicitly copied or mounted.

See the [API and CLI guide](../advanced/api-and-automation.md) for remote HTTPS options. Keep the password out of shell history and command arguments.

## Release validation note

Clean-machine restore on separate physical hardware without access to the original volume remains a pre-1.0 checklist item ([release readiness](../../release-readiness.md)). Test restoring your own backup to a scratch Node before relying on it.
