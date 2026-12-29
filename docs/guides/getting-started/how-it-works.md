# How Blind Compass works

Every time your phone or computer opens a website, it first asks a **DNS resolver** to turn a name (like `example.com`) into an IP address. With ordinary DNS, one company—usually your ISP or a public DNS provider—sees both **who asked** (your IP address) and **what was asked** (every domain name).

Blind Compass splits that knowledge across **three separate hops operated by three different parties**:

```text
Your device
  -> Local Blind Compass Node (Views -> Local zones -> Blocking -> Optimistic cache)
       -> Hop 1: VPN Exit        (knows your home IP, NOT the domain name)
            -> Hop 2: Relay      (sees VPN Exit IP + encrypted blob, NOT your IP or domain)
                 -> Hop 3: Resolver (sees Relay IP + domain name, NOT your IP or VPN provider)
```

## Step-by-step inside your Node

1. **Client View:** Matches the request by which listener it arrived on and the device's IP range (CIDR). Unlisted or refused clients are rejected before deeper processing.
2. **Local zones:** Answers your private home names immediately without sending them outside your network.
3. **Blocking:** Checks the name against your enabled **Protections**, **Blocklists**, **Allowlists**, and **Custom rules**. Blocking happens locally on your appliance—no third party needs to see your household rules.
4. **Optimistic cache:** Returns fresh cached answers immediately. When an entry expires (up to `stale_max_age`, default `24h`), it can serve the stale answer with a short synthetic TTL (`30s`) while refreshing in the background so browsing bursts are less closely tied to upstream packets.
5. **Userspace WireGuard VPN (`wireguard-go`):** Sends uncached outside lookups through an in-memory WireGuard **Tunnel**. No kernel modules, `/dev/net/tun`, or `CAP_NET_ADMIN` are required.
6. **Three-operator, three-network 3-hop route:** Uses anonymized **DNSCrypt v2** (default) or **ODoH** (`upstream.protocols: [dnscrypt, odoh]`, with `upstream.odoh_share`, default `50%` of primary routes) through a **Relay** and **Resolver**. Blind Compass checks that the VPN **Exit**, **Relay**, and **Resolver** each have a distinct **operator**, a distinct routed **ASN** (from an embedded `iptoasn.com` table; unknown addresses are refused), and a distinct subnet (`/24` for IPv4, `/48` for IPv6). In ODoH mode, a target resolver’s key is trusted only after two VPN exits in different networks fetch the same key `2` to `10` minutes apart. ODoH is suspended on direct egress.
7. **Primary and backup routes:** A **Tunnel** starts serving once it has one **primary route** within `upstream.max_rtt_ms` (default `90` ms) and one route run by different operators—which may be a slower **Backup Route** within `upstream.backup_max_rtt_ms` (default `600` ms). Backups carry no normal traffic; they retry bogus or failed answers through different operators and act as a last resort if every primary fails.
8. **Local DNSSEC validation (on by default):** Blind Compass validates DNSSEC signatures itself (`dnssec.validate: true`) instead of trusting the resolver’s `AD` bit. It asks upstream resolvers with `DO=1` and `CD=1` so it can inspect the signatures and judge them locally against the compiled-in IANA root trust anchors (or custom `dnssec.trust_anchors`). Nothing is returned before validation finishes. Bogus answers return `SERVFAIL` with an Extended DNS Error (EDE), and stale cache entries never stand in for a bogus answer. Routes that return data failing validation while a disjoint route validates the same question are reported; three reports within `10` minutes quarantine that route engine-wide (`bogus_data`).
9. **Fail-closed kill switch:** If all VPN tunnels are down or fail verification, fresh external lookups return `SERVFAIL`. Local zones and eligible stale cache entries keep answering. Upstream traffic never falls back to your home internet connection unless the daemon is explicitly started with `--allow-direct-egress`.

## Two ways the VPN picks exits

- **Rotation (`rotate`, default):** Keeps one active **Tunnel** and periodically switches to another **Server** on a random timer (default `15m` to `45m`). The new tunnel is verified before old connections drain (`5s` grace period).
- **Scatter (`scatter`, opt-in):** Keeps multiple concurrent tunnels active and spreads lookups across different exits and **Routes** at the same time.

## What Blind Compass does **not** protect against

Be realistic about privacy limits:

- **Your ISP still sees encrypted traffic to websites** once DNS returns an IP address, and it sees encrypted WireGuard UDP traffic to your VPN **Servers**.
- **DNSSEC validation is local, not perfect if a site itself is misconfigured.** Blind Compass validates signatures itself by default (`dnssec.validate: true`), so a dishonest resolver cannot fake a valid answer. If a website breaks its own DNSSEC records, Blind Compass returns `SERVFAIL` unless you add a **Negative Trust Anchor** under **System → Cache & logging** (which skips validation for that domain). `upstream.require_dnssec` is retired and ignored; route admission tests that each route can carry DNSSEC data, including the root `DNSKEY` set (larger than 1232 bytes).
- **Keys live in process memory while running.** Secrets are encrypted at rest with AES-256-GCM in `blind-compass.db`, but decrypted keys must sit in RAM while the daemon uses them.
- **Query History trade-off:** By default (**Standard**), the last `2,000` queries are kept in memory only (no disk writes). Switch to **Maximum privacy** (`disable_history: true`) to keep no individual query history, or opt into **Persistent** disk logging (`logs/queries.jsonl`, default `7` days retention).
- **Two-hop mode weakens separation.** Switching from `3-hop` (default) to `2-hop` sends lookups straight from the VPN exit to the Resolver without a Relay.
- **Direct-egress override disables the kill switch.** Starting with `--allow-direct-egress` allows lookups to leave over the host network when no tunnel is up. Leave it off for normal household use.

## Next steps

- Check what you need first: [Requirements and VPN prerequisites](requirements.md)
- Try it on one device: [Quickstart](quickstart.md)
- Browse terms: [Glossary](../../../GLOSSARY.md)
