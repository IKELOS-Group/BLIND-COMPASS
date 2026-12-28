# Pairing (two Nodes as one DNS service)

Pairing is an **optional advanced feature** — set up and verify one Node before adding a second.

A **Pair** runs two Blind Compass **Nodes** (a **Primary** and a **Secondary**) as one redundant household DNS service:

- **Primary** holds the shared settings (Zones, Views, Blocklists, Custom rules, VPN pool definitions, etc.) and exposes an authenticated replication stream (`GET /api/v1/ha/snapshot` and delta updates).
- **Secondary** applies shared settings into its local SQLite database while **running its own independent WireGuard tunnel rotation and 3-hop route benchmarking**. Both Nodes never share a single tunnel failure point.

## Important VPN key rule for Pairs

- **Mullvad:** Both Nodes **can share one Mullvad device key**. Blind Compass automatically divides the Mullvad server list into two separate halves so the Nodes pick different exits.
- **Custom WireGuard profiles:** Create a **separate WireGuard device key** for each Node. Two Nodes using the same custom key on the same server will disconnect each other.

## Configuration (`ha`)

Configure under **System -> Replication** or in YAML (`ha`):

| Field | Role | Description |
| --- | --- | --- |
| `mode` | Both | `standalone` *(default)*, `primary`, or `secondary` |
| `node_name` | Both | Friendly name for this Node |
| `listen_address` | Primary | `ip:port` for the replication listener (requires TLS on non-loopback) |
| `primary_url` | Secondary | `https://ip:port` (**IP literal only**) |
| `server_name` | Secondary | Expected TLS certificate hostname |
| `ca_pem` | Secondary | CA certificate PEM used to verify the Primary |
| `token` | Both | Shared HA cluster token (stored encrypted, write-only) |

## Authentication note

Disabling local sign-in (`auth.local_disabled: true`) in a Pair requires a reachable Peer that supports OIDC so you cannot lock out the Secondary.

## Verification

Check Pair status on either Node in **System -> Replication** or from the CLI:

```sh
docker compose exec blind-compass blind-compassctl ha status
```

Expected: `Connected: true` on the Secondary, matching revisions between Primary and Secondary, and each Node showing its own healthy VPN **Tunnel**.

## Rollback to standalone

Set `ha.mode` back to `standalone` on each Node (via console or YAML) so both Nodes operate independently. Remember to remove any Secondary IP from your router's DHCP DNS if you plan to shut it down.
