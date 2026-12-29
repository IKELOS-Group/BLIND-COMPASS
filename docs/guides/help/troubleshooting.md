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

This is usually the **fail-closed kill switch** working as designed when no verified VPN **Tunnel** and eligible routes are ready, or **local DNSSEC validation** rejecting a broken or forged response.
1. Open **VPN & Routes** (or run `blind-compassctl status`).
2. Check for fault codes in [Connection diagnostics](../vpn/diagnostics.md):
   - `no_reply` -> check peer public key, IP:port endpoint, private key, and outbound UDP firewall rules.
   - `slow_routes` -> check [the fastest route and your latency limits](../vpn/diagnostics.md#tune-the-latency-limits). Compare the measured median in **Events** with `max_rtt_ms` (default `90` ms) and `backup_max_rtt_ms` (default `600` ms).
   - `few_operators` -> hop policy (`exclude_operators` or `require_distinct_jurisdictions`) left no valid `VPN -> Relay -> Resolver` triple.
   - `insufficient_disjoint_routes` -> no second route with different operators was found (see below).
   - `vpn_network_unknown` / `vpn_network_overlap` -> your VPN endpoint’s ASN is missing from the built-in table or overlaps every eligible route’s ASN or subnet.

## A site fails with `SERVFAIL` because its DNSSEC is broken

When local DNSSEC validation is on (the default), a website with expired, missing, or invalid DNSSEC signatures returns `SERVFAIL` instead of an unverified address. Stale cached answers never replace a bogus verdict.

1. **Check the verdict:** Open **Queries** (or **Search** if the **Lookup Archive** is enabled) and look for the **DNSSEC bogus** badge and Extended DNS Error (for example `7: signature expired`, `9: DNSKEY missing`, or `10: RRSIGs missing`).
2. **Confirm with Trace:** On **VPN & Routes**, click **Trace** and look up the domain name. Trace shows the validated chain of trust, where validation ended, and any retry on a second route with different operators. If both routes return `bogus` for the same reason, the problem is most likely on the website’s own DNS servers rather than your route.
3. **Rule out a general validation problem:** Run the **DNSSEC** self-test (see below). If signed test domains resolve and broken test domains return `SERVFAIL`, validation is working normally.
4. **Temporary escape hatch (Negative trust anchor):** If you still need to reach that domain while its owner fixes DNSSEC, an administrator can add it under **System → Cache & logging → DNSSEC → Negative trust anchors** (YAML: `dnssec.negative_trust_anchors`).
   - **Risk:** Nothing at or below a negative trust anchor is validated, so tampered or spoofed DNS answers for that domain will be accepted. Use the narrowest domain name possible and remove it once the site fixes its signatures. (The DNS root `.` cannot be added; use `dnssec.validate: false` only if you understand the risk of turning off validation everywhere.)

## No tunnel serves because no backup route was found

A tunnel starts serving only once it has **one primary route** within `upstream.max_rtt_ms` (default `90` ms) **and one route run by different operators** (which may be a slower **Backup Route** within `upstream.backup_max_rtt_ms`, default `600` ms).

1. **Check the Routes page:** Open **VPN & Routes** and check the fault banner and route states:
   - **Routes** marked **Backup** are within `backup_max_rtt_ms` but slower than `max_rtt_ms`.
   - `exit: the disjoint route is a backup, so a retry there is slower.` means the tunnel is serving, with a backup providing operator separation.
   - `exit: serving from backup route only.` means every primary route failed and backups are answering as a last resort while replacements are found.
   - Quarantined routes show their reason: for example `bogus_data` (returned data that failed DNSSEC validation 3 times in 10 minutes), `dnssec_material` (`cannot carry DNSSEC answers larger than 1232 bytes`), `network_unknown`, or `network_overlap`.
   - `insufficient_disjoint_routes` means the tunnel has no pair of routes with completely different operators.
   - `vpn_network_unknown` means the VPN endpoint’s IP address was not found in the built-in `iptoasn.com` table. Try another VPN exit.
   - `vpn_network_overlap` means the VPN endpoint shares an ASN or `/24` (IPv6 `/48`) subnet with every otherwise eligible route. Try another VPN city or provider.
2. **Adjust latency limits if needed:** Under **VPN & Routes → Settings**, raise **Backup latency limit** (`backup_max_rtt_ms`, default `600` ms) to let slower backup routes satisfy the second-route requirement, or raise **Latency limit** (`max_rtt_ms`, default `90` ms) if all routes are slightly above it. Both settings accept up to `30000` ms; `backup_max_rtt_ms` must be at least `max_rtt_ms`.
3. **Check hop filters:** If you set **Excluded operators**, **Distinct jurisdictions per hop**, or **Use only my stamps**, relaxing them may restore an independent second route. Also ensure **Routes per tunnel** (`pool_size`) is at least `2`.

## Running the DNSSEC self-test

Open **System → Diagnostics & support** and click **Test DNSSEC** in the **DNSSEC** card (API: `POST /api/v1/diagnostics/dnssec`, `apply` scope).

- It queries known signed names (`internetsociety.org`, `sigok.verteiltesysteme.net`, expecting `NOERROR`) and deliberately broken names (`dnssec-failed.org`, `sigfail.verteiltesysteme.net`, expecting `SERVFAIL`, 6 attempts each).
- A status of **Working** means signed names resolved and **0** bogus attempts leaked.
- **Problem** means a broken name resolved or a signed name returned an unexpected response; the table lists any route that leaked.
- **Incomplete** or **Could not run** means some or all lookups received no upstream reply—check that a tunnel is up and routes are usable, then test again.
- If you see a conflict message, another trace or the health checks’ cached run is still in progress; wait a few seconds and retry.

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

## Large answers and route admission

Each route is tested with an 8-probe burst that includes the root `DNSKEY` set (larger than 1232 bytes). Routes that cannot carry large DNSSEC answers are quarantined as `dnssec_material` (`cannot carry DNSSEC answers larger than 1232 bytes`). For ordinary lookups, relayed answers larger than about 4 KB can still hit transport limits.
