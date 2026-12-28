# Protection profiles, filtering, and exceptions

All blocking happens **locally on your Node**. Remote **Blocklists** are downloaded **through your active WireGuard Tunnel**, never over your home internet connection.

## Protection Profiles

Choose a starting preset in the setup wizard or under **Blocking -> Protections**:

| Profile | What it enables | Trade-off |
| --- | --- | --- |
| **Essential** | `threat-intel`, `local-addresses`, `crypto-mining`, `idn-homographs` | Malware, phishing, rebinding, cryptominers, and homographs; lowest breakage risk |
| **Balanced** *(recommended)* | Essential plus `hagezi-normal` and `adguard-dns-popup` | Curated ad and common tracker blocking with low site breakage |
| **Strict** | Essential plus `generated-domains`, `high-risk-tlds`, `dynamic-dns`, `tunneling`, `data-drop`, and `hagezi-pro-plus` | Broader blocking; higher risk of broken sites, shortened links, or apps |
| **Custom** | Keep or choose individual **Protections** and **Blocklists** yourself | Full control |
| **Disabled** | Turns off DNS filtering | Encrypted VPN and relay resolution stay on |

The profile card displays a **List downloads** readiness indicator and a **Refresh lists** button.

## Individual Protections (`Blocking -> Protections`)

All 11 safeguards can be toggled individually (switching one puts the profile in **Custom**):

- **In Essential & Balanced:**
  - `threat-intel` — Threat Intelligence Feeds (malware, phishing, C2 lists)
  - `local-addresses` — Local Network Addresses (blocks external answers pointing at private/loopback/link-local IPs to reduce DNS rebinding; leaves local zones and `100.64.0.0/10` alone)
  - `crypto-mining` — Cryptocurrency Mining (NoCoin list)
  - `idn-homographs` — Mixed-alphabet look-alike domain check
- **Additional (some enabled by Strict — review warnings first):**
  - `generated-domains` — Newly registered algorithmically generated domains (14 days)
  - `high-risk-tlds` — Heavily abused top-level domains
  - `dynamic-dns` — Free dynamic DNS hostnames (allow your own if you use one)
  - `tunneling` — Quick-tunnel services (e.g., ngrok, Cloudflare quick tunnels)
  - `data-drop` — Paste/file-drop services *(also blocks legitimate use)*
  - `free-hosting` — Default free hosting subdomains *(warning: blocks legitimate sites on `github.io`, `pages.dev`, `vercel.app`, `netlify.app`, etc.)*
  - `web3-gateways` — Public decentralized web gateways

## Blocklists, Allowlists, and Custom rules

- **Blocklists (`Blocking -> Blocklists`):** Subscribe from the built-in **Blocklist Catalog** or add `https://` / local `file://` lists (`auto`, `adblock`, `hosts`, or `domains` format).
- **Allowlists:** Subscribed exception lists (`allow: true`) that override ordinary entries of every **Blocklist**.
- **Custom rules (`Blocking -> Custom rules`):** Operator-written rules in Adblock syntax (e.g., `||ads.example.com^`, `@@||allow.example.com^`, `$important`, `$dnsrewrite=...`). **Custom rules outrank every Blocklist and Allowlist.**
- **Per-View scope:** Lists and rules can apply to all **Views** or only selected ones.

### Blocking response modes (`Blocking -> Settings`)

| Mode | Answer returned for blocked names |
| --- | --- |
| `zero-ip` *(default)* | `0.0.0.0` / `::` (default TTL `60s`) |
| `nxdomain` | Name does not exist |
| `refused` | Query refused |

Use the runtime pause control (for example 5m, 15m, or 1h, or 10m from the inspector) globally or for a **View**/client when troubleshooting a broken site. Pauses live in memory only and expire automatically.

## Query history privacy

Set under the setup wizard or **System -> Cache & logging** (`telemetry`):

| Setting | YAML fields | What the Node keeps |
| --- | --- | --- |
| **Maximum privacy** | `disable_history: true`, `persist_queries: false` | No individual query history |
| **Standard** *(recommended)* | `disable_history: false`, `persist_queries: false`, `ring_size: 2000` | Most recent `2,000` queries **in memory only** |
| **Persistent** | `disable_history: false`, `persist_queries: true`, `retention_days: 7` *(default)* | Disk log (`logs/queries.jsonl`) kept for the chosen number of days |

*(While disk logging is enabled, the console displays a persistent warning banner. Enabling persistent query logging via the API requires an `admin` token.)*

## Verification and rollback

1. Check **List downloads** under **Blocking -> Protections** (or **Blocking -> Blocklists**) to confirm selected lists are ready.
2. If a legitimate site breaks, pause blocking briefly, inspect **Queries** (when history is enabled), and add a narrow allow rule (`@@||domain.example^`) under **Blocking -> Custom rules**.
3. Switch back to **Balanced** or delete/disable a custom rule or list at any time.
