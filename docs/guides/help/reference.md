# Reference

Quick lookup for flags, commands, environment variables, ports, files, and configuration defaults for `blind-compassd` and `blind-compassctl`.

## Release component status

| Component | Status |
| --- | --- |
| `blind-compassd`, `blind-compassctl`, embedded web UI, `--home-lan` direct LAN HTTPS `:8053`, 5-step setup wizard, local DNSSEC validation, Protection Profiles, `Maximum privacy`, portable `.bcbak` Backups, 8 health checks, sanitized Support Reports, Pair, Archive, Assistant, OIDC/SCIM, REST API | Implemented in alpha source (automated tests) |
| `compose.yaml`, `./install.sh`, `./scripts/preflight.sh`, `.env.example`, `LICENSE` draft, `THIRD_PARTY_NOTICES.md` | Present in this repository |
| `ghcr.io/ikelos-group/blind-compass` images, signed artifacts, checksums, SBOM, live Mullvad/WireGuard/ARM64/clean-machine restore/timed-15m tests | Unpublished / pending |

## `blind-compassd` flags

| Flag | Default | Notes |
| --- | --- | --- |
| `--data-dir` | `/var/lib/blind-compass` | Overridden by `BLIND_COMPASS_DATA_DIR` |
| `--control-addr` | `127.0.0.1:8053` | Non-loopback requires TLS (port used when combined with `--home-lan`) |
| `--home-lan` | *(none)* | `'auto'` or explicit LAN IPv4; enables direct LAN HTTPS console on port `8053` |
| `--allowed-host` | *(none)* | Repeatable plain hostname for a local loopback reverse proxy |
| `--config` | *(none)* | Optional YAML file applied at every startup |
| `--allow-direct-egress` | `false` | **CLI-only.** Allows host-network DNS egress when no VPN tunnel is up; weakens privacy |
| `--log-level` | `info` | `debug`, `info`, `warn`, `error` |
| `--version` | — | Print version and exit |

## `blind-compassctl` commands & client flags

Client flags (for API commands):
- `--url` (env `BLIND_COMPASS_URL`, default `http://127.0.0.1:8053`)
- `--token-file` (or env `BLIND_COMPASS_TOKEN`)
- `--ca-file` (PEM CA certificate for verifying HTTPS control API)

Subcommands:
- `setup-token [--data-dir DIR]`
- `check [-f FILE | FILE]`
- `config export [--secrets redacted|sealed] [-o FILE]`
- `config apply -f FILE [--dry-run] [--revision N]`
- `backup <create|verify|restore|list> [flags]` *(flags: `--data-dir`, `--url`, `--token-file`, `--ca-file`, `--password-stdin`, `--password-file`, `--pre-upgrade`, `-o`, `-f`, `--include-query-history`)*
- `import [--site --zone-dir --corefile --adguard --dry-run -o --apply]` *(alias: `import-ikelos`)*
- `bench`
- `status [--json]`
- `rotate`
- `ha status`
- `hash-password`
- `version`

## Environment variables

| Variable | Where used | Purpose |
| --- | --- | --- |
| `BLIND_COMPASS_LAN_IP` | `compose.yaml` / `./install.sh` / `./scripts/preflight.sh` | Selected LAN IPv4 address (or `auto`, the default in `.env.example`) for direct HTTPS console on port `8053` |
| `BLIND_COMPASS_DATA_DIR` | `blind-compassd`, `blind-compassctl setup-token` | Override data directory (default `/var/lib/blind-compass`) |
| `BLIND_COMPASS_VAULT_KEY` | `blind-compassd` | Replaces `vault.key` master keyfile |
| `BLIND_COMPASS_URL` | `blind-compassctl` | Control API base URL |
| `BLIND_COMPASS_TOKEN` | `blind-compassctl` | API bearer token (`bct_...`) |
| `BLIND_COMPASS_BACKUP_PASSWORD` | `blind-compassctl backup` | Backup password alternative to `--password-stdin` / `--password-file` |

## Ports

| Port | Protocol | Purpose |
| --- | --- | --- |
| `8053` | TCP | Web console & REST API (`https://<BLIND_COMPASS_LAN_IP>:8053` in direct-LAN Compose; `http://127.0.0.1:8053` native default) |
| `53` | UDP / TCP | Household LAN DNS (when confirmed/configured; unconfigured native daemon uses `127.0.0.1:5353`) |
| `853` | TCP | Optional DNS-over-TLS (DoT) listener |
| `443` | TCP | Optional DNS-over-HTTPS (DoH) listener |
| `51820` | UDP (outbound) | Default Mullvad WireGuard port (custom profiles use configured endpoint port) |

## Data directory (`/var/lib/blind-compass`)

| Path | Contents |
| --- | --- |
| `vault.key` | AES-256-GCM master key (mode `0600`) |
| `blind-compass.db` | SQLite configuration database (secrets sealed) |
| `console-cert.pem` / `console-key.pem` | Persisted self-signed HTTPS certificate and key for `--home-lan` |
| `setup-token` | One-time Setup Token (removed once first admin is created) |
| `backups/` | Local pre-upgrade and scheduled `.bcbak` encrypted backups |
| `zones/` | BIND zone files referenced by `zones[].file` |
| `lists/` | Local blocklists referenced by `file://` URLs |
| `filter-cache/` | Last good copy of downloaded blocklists |
| `logs/` | Query log (`queries.jsonl`), only when `telemetry.persist_queries: true` |

## YAML top-level sections & key defaults (`version: 1`)

| Section | Key defaults |
| --- | --- |
| `site` | `name`, `base_domain` (`compass.<base_domain>` allowed Host) |
| `listeners[]` | `protocol`: `dns`, `dot`, or `doh`; `address`: `ip:port` |
| `views[]` | `action`: `allow` *(default)*, `refuse`, `drop`; `listeners`, `client_cidrs`, `no_blocking`, `no_upstream` |
| `zones[]` | `policy`: `authoritative` *(default)*, `fallthrough`, `nxdomain`; `file`, `raw`, `records`, `auto_ptr` |
| `reverse_resolvers[]` | `address` (private/local/CGNAT, default `:53`), `cidrs` |
| `blocklists[]` | `url` (`https://` or `file://`), `format` (`auto`, `adblock`, `hosts`, `domains`), `allow`, `catalog` |
| `rules[]` | Adblock syntax, outranks lists |
| `blocking` | `mode`: `zero-ip` *(default)*, `nxdomain`, `refused`; `ttl`: `60`; `refresh_interval` |
| `protections` | `enabled` list of Protection IDs |
| `vpn` | `mode`: `rotate` *(default)* or `scatter`; `min_interval`: `15m`; `max_interval`: `45m`; `drain_grace`: `5s`; `mullvad.port`: `51820`; profile `mtu`: `1420` |
| `upstream` | `hops`: `3-hop` *(default)* or `2-hop`; `protocols`: `dnscrypt` (`odoh` supported with `dnscrypt`, `doh` 2-hop only); `odoh_share`: `50` (`0` disables ODoH); `pool_size`: `6` *(minimum `2`, maximum `64`)*; `max_rtt_ms`: `90`; `backup_max_rtt_ms`: `600` *(or `max_rtt_ms` if higher)*; `retry_after`: `1200ms`. *(Retired and ignored: `require_dnssec`, `relays[].asn`, `resolvers[].asn`.)* |
| `cache` | `max_entries`: `100000`; `stale_max_age`: `24h`; `stale_ttl`: `30`; `max_ttl`: `86400` |
| `dnssec` | `validate`: `true` *(default when omitted)*; `trust_anchors`: compiled-in IANA root `DS` records (key tags `20326`, `38696`); `negative_trust_anchors`: empty. *(Admin scope required to change.)* |
| `telemetry` | `disable_history`: `false`; `ring_size`: `2000`; `persist_queries`: `false`; `persist_path`: `queries.jsonl`; `retention_days`: `7` *(when persisting)* |
| `archive` | Disabled by default (`enabled: false`); adds `verdict`, `do`, `cd`, `ad`, and `ede` columns automatically |
| `assistant` | Disabled by default (`enabled: false`) |
| `tls` | `mode`: `""`, `pem`, `tailscale`, or `acme` (`cloudflare`, `route53`, `rfc2136`) |
| `ha` | `mode`: `standalone` *(default)*, `primary`, or `secondary` |
| `auth` | `local_disabled`, `users[]` (Argon2id/bcrypt), `realms[]` (OIDC + SCIM v2) |

## DNSSEC and backup-route Prometheus metrics (`GET /metrics`)

| Metric | Type | Labels / Meaning |
| --- | --- | --- |
| `blind_compass_dnssec_verdicts_total` | Counter | `status` (`secure`, `insecure`, `bogus`) — upstream answers validated |
| `blind_compass_dnssec_fetches_total` | Counter | `DS` and `DNSKEY` lookups made to validate answers |
| `blind_compass_dnssec_disjoint_retries_total` | Counter | Bogus or failed answers retried on an operator-disjoint route |
| `blind_compass_dnssec_routes_reported_total` | Counter | Routes reported for data that failed validation |
| `blind_compass_backup_route_answers_total` | Counter | `reason` (`retry`, `last_resort`) — lookups answered by a backup route |
