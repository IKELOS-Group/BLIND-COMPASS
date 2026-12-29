# Configure Mullvad VPN

> Live testing with a real Mullvad account is still pending ([release readiness](../../release-readiness.md)).

Blind Compass includes a built-in Mullvad server catalog so you can rotate across multiple Mullvad **Servers** with a single device key—without downloading dozens of `.conf` files.

## What you need from Mullvad

- A Mullvad account with a **WireGuard device private key**
- That device's assigned **tunnel IP address(es)** (for example `10.x.x.x/32`, optionally IPv6)

*(Your Mullvad private key is encrypted at rest with AES-256-GCM and is write-only in the console and API.)*

## Configure in the console

1. Open **VPN & Routes** in the web console.
2. Under the Mullvad section, enter your **Private key** and **Addresses**.
3. Choose optional server filters:
   - **Countries** (two-letter codes such as `us`, `se`, `ch`, `de`)
   - **Cities** (city codes such as `dal` or `us-dal`)
   - **Owned only** (`owned_only`: restrict to Mullvad-owned hardware)
   - **Maximum distance** (`max_distance_km` from a given `latitude` / `longitude`)
   - **Port** (`port`, default `51820`)
4. Use the server preview to see how many matching Mullvad **Servers** remain before saving.
5. Save your changes.

*(In YAML, these fields live under `vpn.mullvad`.)*

## How operator and network separation treats Mullvad

Blind Compass automatically sets the operator for Mullvad **Servers** so it will **never** pair a Mullvad VPN **Exit** with a Mullvad **Relay** or **Resolver**, and also enforces distinct routed ASNs (from its embedded `iptoasn.com` table) and `/24` (IPv6 `/48`) subnets across hops.

## Catalog updates

Blind Compass starts with a built-in snapshot of Mullvad servers so it needs zero plaintext DNS on cold boot. Background refreshes download updates **through the active WireGuard Tunnel**, never over your home internet connection.

## Two-Node (Pair) note

In a **Pair**, both Nodes can share one Mullvad device key: Blind Compass splits the Mullvad server list into separate halves so the two Nodes do not pick the same server simultaneously.

## Verification

1. Check **VPN & Routes** in the console (or run `docker compose exec blind-compass blind-compassctl status`).
2. Confirm Egress reports `healthy=true` and at least one **Tunnel** is active.
3. Run a fresh lookup test through the tunnel without bypassing the VPN — see [Connection diagnostics](diagnostics.md).

## Rollback / disable

Disable Mullvad in **VPN & Routes** and save. With no other active VPN profile, external lookups will fail closed with `SERVFAIL` while your local zones and stale cache continue answering.
