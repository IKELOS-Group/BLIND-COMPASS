# API, CLI, and automation

The web console, REST API, and YAML files all edit the **exact same configuration**.

## Using `blind-compassctl` with the self-signed LAN certificate

Put API flags (`--url`, `--token-file`, `--ca-file`) **after** the subcommand. For commands that run inside the container against the local data directory (`setup-token`, `backup` local mode), no API token is needed:

```sh
docker compose exec blind-compass blind-compassctl setup-token
docker compose exec blind-compass blind-compassctl backup list
```

For commands that call the HTTPS API on port `8053`, extract the Node's self-signed certificate temporarily so TLS verification succeeds without disabling certificate checks:

```bash
docker compose cp blind-compass:/var/lib/blind-compass/console-cert.pem ./console-cert.pem
export BLIND_COMPASS_URL=https://192.168.1.50:8053   # Replace with your Node's LAN IPv4
read -rs -p "API token: " BLIND_COMPASS_TOKEN     # Bash, from System -> Authentication -> Tokens
export BLIND_COMPASS_TOKEN

blind-compassctl status --ca-file ./console-cert.pem
blind-compassctl config export --ca-file ./console-cert.pem -o site.yml
blind-compassctl check -f site.yml
blind-compassctl config apply -f site.yml --dry-run --ca-file ./console-cert.pem
blind-compassctl config apply -f site.yml --ca-file ./console-cert.pem
unset BLIND_COMPASS_TOKEN
```

*(Delete `./console-cert.pem` afterward if no longer needed. Never commit tokens, certificates, backups, or unredacted configs to Git. A `<redacted>` secret marker preserves the stored secret on apply; if `auth.users` is present in an applied file, it replaces local accounts.)*

## `blind-compassctl` subcommands

| Command | Purpose |
| --- | --- |
| `setup-token [--data-dir DIR]` | Print the one-time **Setup Token** |
| `check [-f FILE \| FILE]` | Validate a YAML configuration offline |
| `config export [--secrets redacted\|sealed] [-o FILE]` | Export YAML from a running Node |
| `config apply -f FILE [--dry-run] [--revision N]` | Validate/diff or apply YAML atomically (`If-Match` optional) |
| `backup <create\|verify\|restore\|list> [flags]` | Create, verify, restore, or list portable encrypted `.bcbak` backups (`--password-stdin`, `--password-file`, `--pre-upgrade`, `-o`, `-f`, `--include-query-history`) |
| `import [--site --zone-dir --corefile --adguard --dry-run -o --apply]` | Import a `site.yml` inventory, BIND `db.*` zones, CoreDNS `Corefile`, or `AdGuardHome.yaml` (alias: `import-ikelos`) |
| `bench` | Re-benchmark upstream **Routes** |
| `status [--json]` | Show daemon, egress, upstream, cache, and listener status |
| `rotate` | Trigger immediate make-before-break VPN exit rotation |
| `ha status` | Show **Pair** replication status |
| `hash-password` | Hash a password from stdin into an Argon2id PHC string |
| `version` | Print CLI version |

## REST API overview (`/api/v1`)

Authenticate with `Authorization: Bearer bct_...`. Tokens use three scopes: `read`, `apply`, and `admin`.

- **Health (no auth):** `GET /healthz`, `GET /api/v1/healthz`
- **Metrics (`read`):** `GET /metrics` (includes `blind_compass_dnssec_*` and `blind_compass_backup_route_answers_total`)
- **Configuration:** `GET /api/v1/config`, `GET /api/v1/config/export`, `POST /api/v1/config/apply`, `PUT`/`PATCH /api/v1/config/{section}`, `PUT /api/v1/config/zones/{index}/records` *(changing `dnssec` requires `admin` scope; `GET /api/v1/config` also returns effective `dnssec_trust_anchors`)*
- **Onboarding & setup:** `GET /api/v1/onboarding`, `PUT /api/v1/onboarding`, `POST /api/v1/onboarding/verify-vpn`, `POST /api/v1/onboarding/confirm-lan-dns`, `POST /api/v1/onboarding/apply-privacy`, `POST /api/v1/onboarding/verify-device`
- **Backups (`admin`):** `GET /api/v1/backups`, `PUT /api/v1/backups/schedule`, `POST /api/v1/backups/export`, `POST /api/v1/backups/create-local`, `GET /api/v1/backups/files/{filename}`, `DELETE /api/v1/backups/files/{filename}`, `POST /api/v1/backups/verify`, `POST /api/v1/backups/restore`
- **Diagnostics & support:** `GET /api/v1/diagnostics`, `POST /api/v1/diagnostics/dnssec` (`apply`), `GET /api/v1/support-report` (`admin`), `GET /api/v1/status`, `GET /api/v1/egress`, `POST /api/v1/egress/rotate`, `GET /api/v1/upstream`, `GET /api/v1/upstream/history`, `POST /api/v1/upstream/rebenchmark`, `GET /api/v1/servers`, `POST /api/v1/servers/preview`, `POST /api/v1/servers/test`, `POST /api/v1/trace`, `GET /api/v1/events`
- **DNS & blocking:** `GET /api/v1/lists`, `POST /api/v1/lists/refresh`, `GET /api/v1/catalog`, `GET /api/v1/protections`, `GET /api/v1/pauses`, `POST /api/v1/pauses`, `DELETE /api/v1/pauses`, `POST /api/v1/rules/{action}`, `POST /api/v1/simulate`, `POST /api/v1/zones/check`, `GET /api/v1/cache`, `POST /api/v1/cache/flush`
- **Queries, Archive & Assistant:** `GET /api/v1/queries`, `GET /api/v1/queries/stream`, `GET /api/v1/archive/status`, `POST /api/v1/archive/{search|top|new|series|overview}`, `GET /api/v1/assistant/status`, `POST /api/v1/assistant/{ask|test}`
- **Auth & Tokens (`admin`):** `GET /api/v1/tokens`, `POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`, `PUT /api/v1/auth/local`, `POST /api/v1/auth/users`, `DELETE /api/v1/auth/users/{username}`, `PUT /api/v1/auth/realms`
- **TLS & HA:** `GET /api/v1/tls`, `GET /api/v1/ha`, `GET /api/v1/pair`

*(Note: `--allow-direct-egress` cannot be turned on through the API or YAML, and secrets are never echoed back in plaintext.)*
