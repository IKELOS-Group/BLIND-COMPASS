# Administration

## Console navigation

The embedded web console is organized into seven top-level pages:

- **Overview** — Health summary, active tunnel, routes, DNSSEC secure/bogus counts, and recent status
- **Queries** — Live in-memory **Query History** inspector (default last `2,000` queries) with DNSSEC verdict badges and quick allow/block actions
- **Search** — Search across the optional external **Lookup Archive**, including DNSSEC verdict and Extended DNS Error filters
- **Blocking** — `Protections`, `Blocklists`, `Custom rules`, and `Settings`
- **Local DNS** — `Zones`, `Client views`, `Reverse resolvers`, and `Query simulator`
- **VPN & Routes** — Mullvad catalog, WireGuard profiles, server preview/test, trace, and route history
- **System** — `General`, `Authentication`, `Listeners & TLS`, `Cache & logging` *(includes **DNSSEC** settings)*, `Lookup Archive`, `Assistant`, `Replication`, `Backups & recovery`, `Diagnostics & support`, and `Configuration`
- **Setup wizard** (`#/setup`) — Opened automatically during first-run setup and reachable from the **Resume setup →** banner while onboarding is active

## Local accounts and sessions

- Passwords must be **at least 10 characters** (max 1,024 in `blind-compassctl hash-password`) and are hashed with **Argon2id**. (Imported `bcrypt` hashes are also accepted.)
- Manage local users under **System -> Authentication -> Local**.
- Browser sessions live **in memory only** (`30m` idle timeout, `12h` maximum lifetime). Restarting the container signs everyone out.

## API tokens (`System -> Authentication -> Tokens`)

Create bearer tokens (prefixed `bct_`) with the minimum scope needed:

| Scope | What it allows |
| --- | --- |
| `read` | View status, config exports (redacted), queries, events, cache, and `/metrics` |
| `apply` | Apply config changes (except DNSSEC, HA, TLS, accounts, or persistent query logging), refresh lists, pause blocking, flush cache, rotate exits, re-benchmark, trace, run the DNSSEC self-test |
| `admin` | Everything including DNSSEC settings, accounts, tokens, HA, TLS, Realms, and enabling persistent query logging |

## TLS certificates (`System -> Listeners & TLS`)

With `--home-lan`, Blind Compass generates and persists a unique self-signed HTTPS certificate (`console-cert.pem` and `console-key.pem` inside `/var/lib/blind-compass`) for `<BLIND_COMPASS_LAN_IP>:8053`. You can replace it later with one of three TLS certificate modes for the console, **DoT** (`:853`), and **DoH** (`:443`):

| Mode (`tls.mode`) | Description |
| --- | --- |
| `pem` | Upload or reference your own PEM certificate and private key |
| `tailscale` | Fetch certificates from the local `tailscaled` Unix socket (`tls.tailscale_socket`) |
| `acme` | Built-in **in-tunnel DNS-01** ACME client supporting `cloudflare`, `route53`, and `rfc2136` (avoids host-network DNS leaks) |

*(Live ACME issuance and Tailscale certificate fetching have not been tested against live services yet.)*

## Optimistic cache (`System -> Cache & logging`)

Defaults:
- Enabled, optimistic mode on (`disable_optimistic: false`)
- `max_entries`: `100000`
- `stale_max_age`: `24h` (keeps answering during brief outages)
- `stale_ttl`: `30` seconds
- `max_ttl`: `86400` seconds (24 hours)

You can flush the cache from the console or via `POST /api/v1/cache/flush`.

## Metrics

Prometheus metrics are exposed at `GET /metrics` and require a `read`-scoped bearer token (or signed-in session).
