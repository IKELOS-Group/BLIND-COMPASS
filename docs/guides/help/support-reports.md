# Support reports and health checks

Open **System -> Diagnostics & support** in the console to run health checks and build a sanitized support report locally.

## The 8 health checks

Click **Refresh** to re-run all eight checks (`GET /api/v1/diagnostics`):

1. **Connectivity** — Whether the Node has a working egress path (warns if `--allow-direct-egress` is enabled).
2. **Tunnel health** — Counts active, connecting/verifying, and failed VPN **Tunnels**.
3. **Private resolution** — Confirms active encrypted **Routes** over non-direct VPN tunnels (and through a **Relay** in 3-hop mode).
4. **Operator and network separation** — Verifies VPN, **Relay**, and **Resolver** use distinct operators, routed ASNs, and network prefixes (`/24` or IPv6 `/48`), and warns if a tunnel lacks two operator-disjoint routes.
5. **List readiness** — Confirms selected **Blocklists** have finished downloading.
6. **DNS listeners** — Checks configured UDP/TCP `53` (and optional DoT/DoH) listeners are running.
7. **Storage** — Verifies data directory access and storage health.
8. **DNSSEC** — Summarizes the cached **DNSSEC** self-test (refreshed every 15 minutes when `OK`/`Problem`, or 1 minute otherwise; run on demand with **Test DNSSEC**).

Each check reports `OK`, `Warning`, or `Problem`, with remediation hints when something needs attention.

## Sanitized support report

Under **Sanitized support report**, click **Generate support report** (`GET /api/v1/support-report`, administrator only):

- Generated **locally on your Node** and **never uploaded automatically**.
- **Included:** Appliance version and status, eight health checks, egress/routes/list counts, storage and backup schedule status, recent event codes (including `dnssec_material`, `bogus_data`, `network_unknown`, `network_overlap`, and `odoh_key_disagreement`), and redacted addresses.
- **Redacted:** Tokens, passwords, hashes and cryptographic keys; query names, client hostnames, zones, and custom rules; raw DNSSEC self-test probe results; raw addresses, custom URLs, paths, and free-form diagnostic text.
- Review the full text in the preview box, then click **Copy** or **Download `.txt`** (`blind-compass-support-<timestamp>.txt`). Sharing it in GitHub Discussions or Issues is always your choice.

## What **never** to share publicly

Even when sharing screenshots or manual exports outside the support report, remove:
- **Setup Token**
- WireGuard `private_key` / `preshared_key` and `vault.key` / `BLIND_COMPASS_VAULT_KEY`
- `.bcbak` backup files, `console-key.pem`, and backup passwords
- API tokens (`bct_...`), HA tokens, ACME credentials, OIDC/SCIM secrets, Archive/Assistant credentials
- Passwords, hashes, real **Query History**, and private household hostnames or IP addresses
