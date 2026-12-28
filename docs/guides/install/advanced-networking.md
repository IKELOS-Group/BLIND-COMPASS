# Advanced networking

Most households should use the default Linux host-network Compose setup described in [Docker Compose](docker-compose.md). Use this page when you have port conflicts, need bridge networking, or run a local reverse proxy.

## Handling port `53` conflicts

On many Linux distributions, `systemd-resolved` listens on `127.0.0.53:53` (loopback only). That does **not** conflict with Blind Compass binding explicitly to your host's LAN IPv4 address (for example `192.168.1.50:53`).

Check what is currently bound (read-only):

```sh
sudo ss -lntup 'sport = :53'
```

- **If something listens only on `127.0.0.53:53`:** Bind Blind Compass listeners to `<BLIND_COMPASS_LAN_IP>:53` instead of `0.0.0.0:53`. You do **not** need to disable `systemd-resolved`.
- **If another DNS service listens on `0.0.0.0:53` or `<BLIND_COMPASS_LAN_IP>:53`:** Either run Blind Compass on an alternate port (such as `5353`) for testing, assign a secondary/dedicated LAN IP address, or stop the conflicting service yourself once you are ready to replace it. Blind Compass never stops host services automatically.

## Bridge networking

Docker bridge networking isolates the container's network namespace, which means:

- You must publish ports explicitly (`8053/tcp`, `53/udp`, `53/tcp`, and optionally `853/tcp` or `443/tcp`).
- Depending on your Docker network driver and OS, incoming DNS packets may appear to come from the bridge gateway IP instead of the real client device's LAN IP. That breaks per-client **Views**, per-client rules, and accurate client addresses in **Query History**.
- To preserve real client IPs, use Linux host networking (`network_mode: host`) with explicit bind addresses and minimal capabilities.

*(A separate bridge-network Compose override is not yet finalized in this pre-release checkout.)*

## Running behind a local reverse proxy (`--allowed-host`)

By default, Blind Compass rejects HTTP requests with unexpected `Host` headers to prevent DNS rebinding. Accepted names are loopback, `localhost`, the bound IP address, `compass.<site.base_domain>`, and configured TLS domain names.

To serve the console under another hostname via a reverse proxy running **on the same machine**:

1. Start `blind-compassd` with `--allowed-host NAME` (repeatable; plain hostname without scheme, port, or wildcard).
2. Configure the proxy to connect to `127.0.0.1:8053` and pass:
   - the original `Host` header
   - `X-Forwarded-For`
   - `X-Forwarded-Proto`

Blind Compass trusts `X-Forwarded-For` and `X-Forwarded-Proto` **only** for hostnames listed in `--allowed-host` and **only** when the request arrives from loopback.

## Direct-egress override (`--allow-direct-egress`)

> **Warning — weakens privacy and disables the kill switch.**

The `--allow-direct-egress` startup flag allows upstream DNS queries to leave directly over the host network when no VPN tunnel is available.

- It is available **only** as an explicit CLI startup flag on `blind-compassd`.
- It cannot be enabled through the web console, REST API, YAML config, installer (`./install.sh`), or setup wizard.
- While active, Blind Compass logs a startup warning, displays a persistent warning banner in the console (`Direct egress is allowed.`), and reports `DirectEgress: true` in `blind-compassctl status`.
- A direct-egress lookup **never** satisfies the setup wizard's VPN verification step.

Do **not** use this flag for normal household operation.

## Rollback

If you tested a non-default port or proxy, revert your `compose.yaml` or `blind-compassd` flags, remove `--allowed-host` or `--allow-direct-egress`, and restart the service. Verify with `blind-compassctl status` that `DirectEgress` is `false`.
