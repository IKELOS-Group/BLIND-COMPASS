# Configure generic WireGuard profiles

> Live testing with a real third-party WireGuard provider and live ODoH are still pending ([release readiness](../../release-readiness.md)).

Use generic WireGuard profiles with providers such as ProtonVPN, IVPN, AirVPN, or your own self-hosted WireGuard server.

## Important rules before importing

1. **Endpoints must be IP addresses and ports (`ip:port`).** Hostnames (like `vpn.example.com:51820`) are rejected because resolving them would require plaintext DNS outside the tunnel.
2. **`operator` is required.** Give every profile a short lowercase slug identifying who operates that server (for example `proton`, `ivpn`, `self-hosted`). Blind Compass uses this slug to enforce `Operator(VPN) != Operator(Relay) != Operator(Resolver)`.
3. **Separate keys for a Pair.** If you run two Nodes in a **Pair**, create a separate WireGuard device key for each Node. Reusing one custom key on the same WireGuard server causes the two Nodes to disconnect each other.

## Import a `.conf` file in the console

1. Open **VPN & Routes** in the web console.
2. Use the WireGuard `.conf` import option (`POST /api/v1/wireguard/import`).
3. Review the imported profile fields:
   - `name` — unique display name
   - `operator` — operator slug (required)
   - `jurisdiction` — optional country code (used if `require_distinct_jurisdictions` is enabled)
   - `private_key` / optional `preshared_key` — stored encrypted (write-only)
   - `public_key` — peer server public key
   - `endpoint` — `ip:port`
   - `addresses` — tunnel interface address(es) (e.g., `10.x.x.x/32`)
   - `allowed_ips` — optional allowed prefixes
   - `mtu` — default `1420`
   - `persistent_keepalive` — optional seconds
4. Save the profile.

*(In YAML, profiles live in `vpn.profiles[]`.)*

## Rotation vs scatter mode

Configure under `vpn.mode`:

| Mode | Behavior | Defaults |
| --- | --- | --- |
| **`rotate`** (default) | One active **Tunnel**; brings up a verified candidate **Server** before draining old connections (make-before-break) | `min_interval: 15m`, `max_interval: 45m`, `drain_grace: 5s` |
| **`scatter`** (opt-in) | Keeps multiple concurrent **Tunnels** active (`scatter_tunnels`) and distributes queries across exits and **Routes** | Up to 16 tunnels validated |

*(To rotate exits automatically, add at least two enabled profiles or use the Mullvad catalog.)*

## Upstream protocol note (DNSCrypt vs ODoH)

- **DNSCrypt v2** (3-hop through an anonymizing **Relay**) is enabled by default.
- **ODoH** (RFC 9230 Oblivious DoH) is **opt-in** (`upstream.protocols: [dnscrypt, odoh]`). It requires `dnscrypt` enabled and `pool_size` of `2` or more. Because Blind Compass never uses an ODoH target key on the same **Tunnel** that fetched it, ODoH starts after the first tunnel rotation (or right away in `scatter` mode).
- **Live ODoH** against public relays has not been tested yet.

## Verification

1. Check **VPN & Routes** (or `docker compose exec blind-compass blind-compassctl status`).
2. Confirm Egress reports `healthy=true` and active 3-hop **Routes**.
3. Follow [Connection diagnostics](diagnostics.md) to verify a fresh uncached lookup and test fail-closed behavior.

## Rollback / disable

Set `disabled: true` on the profile in **VPN & Routes** (or delete it) and save. External lookups return `SERVFAIL` when no healthy **Tunnel** remains; local zones and stale cache entries keep answering.
