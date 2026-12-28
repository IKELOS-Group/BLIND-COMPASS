# Local DNS: zones, views, and reverse resolvers

Local DNS lets your Blind Compass Node answer private household hostnames (like `nas.home.internal`) directly—without sending those names to any VPN, Relay, or public Resolver.

## Client Views (`Local DNS -> Client views`)

A **View** groups DNS clients by listener and client IP range (`client_cidrs`). Views are checked **in list order**; the **first matching View wins**. Any client matching no View is refused.

Each View supports:
- `listeners` — restrict to named listener(s) (empty = any listener)
- `client_cidrs` — client IP prefixes in CIDR notation (empty = any IP)
- `action` — `allow` *(default)*, `refuse`, or `drop`
- `no_blocking` — skip blocklists for this View
- `no_upstream` — answer authoritative local zones only (never query outside)

## Zones (`Local DNS -> Zones`)

Zones answer names belonging to your home domain(s). The longest matching zone visible to the client's View answers.

| Zone policy | Behavior for names not in the zone |
| --- | --- |
| `authoritative` *(default)* | Return `NXDOMAIN` / `NODATA` (never ask outside) |
| `fallthrough` | Continue down the DNS pipeline |
| `nxdomain` | Return `NXDOMAIN` for the entire subtree |

Ways to define records:
- **Structured records** in the UI or YAML (`SOA`, `NS`, `A`, `AAAA`, `CNAME`, `TXT`, `SRV`, `MX`, `PTR`, `HTTPS`/`SVCB`, plus `@` and `*` wildcards).
- **Raw BIND zone text** (`raw`) or a zone file inside the data directory's `zones/` folder (`file`).
- **Automatic reverse records (`auto_ptr: true`):** Synthesizes PTR answers for local `A`/`AAAA` records automatically.
- **Per-View overrides:** Two zones may share a name if their `views` do not overlap, and individual structured records can override records for specific Views.

## Reverse Resolvers (`Local DNS -> Reverse resolvers`)

A **Reverse Resolver** is a DNS service on your own local network (such as your router) that Blind Compass asks for hostnames of **private, local, or CGNAT client addresses** (PTR lookups) when no local zone answers. It is **never** used for external lookups.

Fields:
- `address` — private/local/CGNAT IP or `ip:port` (defaults to `:53`)
- `cidrs` — optional private/local/CGNAT client prefixes (empty matches every allowed private client address)

## Query Simulator (`Local DNS -> Query simulator`)

Use the built-in simulator to test how Blind Compass handles a name **before** moving devices:
1. Pick a listener, client IP address, domain name, and record type.
2. Inspect which **View**, **Zone**, **Protection**, **Blocklist**, or **Custom rule** matched and what answer would be returned.

## Verification and rollback

- Verify with `dig @192.168.1.50 nas.home.internal` (replace with your Node IP and local name).
- To undo a zone, View, or record change, edit or remove it in **Local DNS** and save (or reapply a previous YAML export).
