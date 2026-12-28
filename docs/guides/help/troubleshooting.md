# Troubleshooting

Start with **read-only checks** before changing your system or disabling protections. Never turn on `--allow-direct-egress` just to make a lookup succeed.

## The installer cannot start

- **No such file or directory** — Run `ls compose.yaml install.sh`. Both files must be in your current directory. Unpack the full source archive first.
- **Permission denied on install.sh** — If a zip extractor removed executable permissions, run `chmod +x install.sh scripts/*.sh`, then `./install.sh --build`.
- **Docker access error** — Run `docker info` and `docker compose version` as your usual user. Check that the local Linux Docker Engine is running, that your account has access and that Compose is version 2.20 or later.
- **No address or several addresses** — [Choose your LAN address](../install/docker-compose.md#choose-your-lan-address), then rerun the installer.
- **Console did not become ready** — Run `docker compose ps -a` and `docker compose logs --tail 30 blind-compass` locally. Check for a port conflict, a wrong address or a volume permission error. Keep raw logs private.

## Browser certificate warning or mismatch

- **Expected on first run:** A self-signed certificate warning is normal on `https://<BLIND_COMPASS_LAN_IP>:8053` before you replace it with a trusted certificate.
- **Fingerprints match:** Proceed to enter your **Setup Token**.
- **Fingerprints do NOT match:** **Stop immediately.** Do not enter your Setup Token or password. Double-check `BLIND_COMPASS_LAN_IP`, check `docker compose ps`, and confirm no other host or proxy is listening on port `8053`.

## Setup Token missing or rejected

- Run inside the Compose project directory on the Docker host:

  ```sh
  docker compose exec blind-compass blind-compassctl setup-token
  ```

- If it says the file does not exist, an administrator account may already have been created (the `setup-token` file is removed once setup completes). Sign in with that account instead.
- Never paste the Setup Token into URLs, public issues, or screenshots.

## `host not allowed` (HTTP 421)

Blind Compass validates the HTTP `Host` header to prevent DNS rebinding.
- Open the console via `https://<BLIND_COMPASS_LAN_IP>:8053` (or `localhost` / `127.0.0.1` for local native runs), `compass.<site.base_domain>`, or a configured TLS domain.
- If using a local reverse proxy on the same host, pass `--allowed-host NAME` to `blind-compassd` (see [Advanced networking](../install/advanced-networking.md)).

## Port `53` or `8053` already in use

Check what is holding the port without stopping anything:

```sh
sudo ss -lntup 'sport = :53'
sudo ss -lntup 'sport = :8053'
```

- If `systemd-resolved` listens only on `127.0.0.53:53`, bind Blind Compass explicitly to `<BLIND_COMPASS_LAN_IP>:53` instead of `0.0.0.0:53`.
- See [Advanced networking](../install/advanced-networking.md#handling-port-53-conflicts) for safe options.

## Outside lookups return `SERVFAIL` (local names work)

This is the **fail-closed kill switch** working as designed when no verified VPN **Tunnel** and 3-hop **Route** are ready.
1. Open **VPN & Routes** (or run `blind-compassctl status`).
2. Check for fault codes in [Connection diagnostics](../vpn/diagnostics.md):
   - `no_reply` -> check peer public key, IP:port endpoint, private key, and outbound UDP firewall rules.
   - `slow_routes` -> Check [the fastest route and your latency limit](../vpn/diagnostics.md#tune-the-latency-limit). Compare the measured median in **Events** with your configured limit.
   - `few_operators` -> hop policy (`exclude_operators` or `require_distinct_jurisdictions`) left no valid `VPN -> Relay -> Resolver` triple.

## Cannot pull `ghcr.io/ikelos-group/blind-compass`

Images are **not published yet**. Build locally from source without pulling:

```sh
./install.sh --build
```

Alternatively, run `docker compose build && docker compose up -d --pull never`.

## A website or app stopped working

1. Pause blocking temporarily (for example 5–10 minutes) in the console.
2. If the site works while paused, check **Queries** for the blocked domain and add a narrow allow rule (`@@||domain.example^`) under **Blocking -> Custom rules**.
3. If you enabled optional **Protections** like `free-hosting` or `data-drop`, review their warnings in [Filtering and protections](../dns/filtering.md) — they block legitimate services too.

## A device seems to bypass Blind Compass

- Check **Secondary DNS** on the device or router — leave it blank when running a single Node.
- Check **IPv6 DNS** (router RDNSS / DHCPv6) — devices may prefer an IPv6 DNS server over IPv4 Blind Compass.
- Check browser/OS encrypted DNS overrides: Windows DoH, Android **Private DNS**, macOS/iOS **iCloud Private Relay**, and browser built-in Secure DNS.

## Relayed answers larger than ~4 KB fail

This is a known current limit. Most ordinary DNS responses are well under 4 KB.
