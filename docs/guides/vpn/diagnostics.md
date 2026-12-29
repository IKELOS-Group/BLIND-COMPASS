# Connection diagnostics

If external lookups fail after configuring your VPN, diagnose the problem **without** bypassing the VPN or enabling `--allow-direct-egress`.

## 1. Check status from the console or CLI

Open **System -> Diagnostics & support** for the **8 health checks**, the **DNSSEC** self-test, and the sanitized support report (see [Support reports](../help/support-reports.md)), or open **Overview** and **VPN & Routes** to inspect:
- Active **Tunnel(s)** and **Exit** RTT
- Active primary and **Backup** 3-hop **Routes** (`Relay -> Resolver`), plus quarantined routes (including `bogus_data`)
- Recent in-memory diagnostic **Events**
- **Test server** (tries one **Server** without switching live traffic onto it)
- **Trace** (runs one real lookup skipping filter and cache, without saving it to **Query History**; shows the DNSSEC verdict, Extended DNS Errors, validated chain of trust, and any retry on a second route; refuses local/special-use names)

To run CLI diagnostics against the direct LAN HTTPS console using the Node's own self-signed certificate:

```sh
docker compose cp blind-compass:/var/lib/blind-compass/console-cert.pem ./console-cert.pem
export BLIND_COMPASS_URL=https://192.168.1.50:8053   # Replace with your Node's LAN IPv4
export BLIND_COMPASS_TOKEN=bct_...                 # From System -> Authentication -> Tokens
blind-compassctl status --ca-file ./console-cert.pem
blind-compassctl bench --ca-file ./console-cert.pem
```

*(Delete `./console-cert.pem` afterward if you do not need it locally, and never commit tokens or certificates to Git. See [API and automation](../advanced/api-and-automation.md).)*

## 2. Common fault codes and what they mean

Blind Compass classifies tunnel and route problems with specific fault codes:

| Fault code | Meaning | What to check |
| --- | --- | --- |
| `key` | Private key cannot be decoded or is malformed | Re-enter your WireGuard private key |
| `config` | Profile settings were rejected | Confirm `endpoint` is `ip:port`, `addresses` is valid CIDR, and `operator` is set |
| `no_reply` | No WireGuard handshake reply (WireGuard does not reveal whether it was wrong key, wrong IP/port, or blocked UDP) | Double-check peer `public_key`, `endpoint`, your key pair, and outbound UDP firewall rules |
| `slow_routes` | At least half of the rejected routes exceeded the latency limit | [Check the fastest measured route](#tune-the-latency-limits) |
| `few_operators` | Your hop rules leave no valid `VPN -> Relay -> Resolver` triple | Check `exclude_operators`, custom stamps, or `require_distinct_jurisdictions` |
| `no_routes` | Eligible routes were tested but failed (loss, timeout, DNSSEC material) | Run `bench` / inspect Events; try another VPN server |
| `vpn_network_unknown` | The VPN endpoint IP was not found in the built-in `iptoasn.com` ASN table | Pick another VPN server or city |
| `vpn_network_overlap` | The VPN endpoint shares an ASN or `/24` (IPv6 `/48`) subnet with every otherwise eligible route | Pick another VPN server, city, or provider |
| `insufficient_disjoint_routes` | No pair of admitted routes uses completely different operators (including backups) | Check `exclude_operators`, **Backup latency limit**, or **Latency limit** |
| `backup_only` | No primary route within `max_rtt_ms` is working; backups are answering as a last resort | Check **Events** and **VPN & Routes** while Blind Compass replaces the exit |
| `stalled` | Tunnel connected earlier but stopped passing traffic | Rotate to another server (`rotate` / **Rotate Exit Now**) |
| `routes_lost` | Routes worked earlier, then all failed | Check network uplink and VPN provider status |

### Tune the latency limits

Both limits apply to the median round trip of an 8-probe admission burst through the full route (including the VPN, relay, and resolver in three-hop mode). A warning describes one rejected pair; other pairs may still work.

- **Latency limit** (`upstream.max_rtt_ms`, default **90 ms**) bounds **primary routes**, which carry normal traffic.
- **Backup latency limit** (`upstream.backup_max_rtt_ms`, default **600 ms**, minimum `max_rtt_ms`) bounds **Backup Routes**. A tunnel serves once it has one primary route and one route run by different operators (which may be a backup). Backups carry no normal traffic; they retry bogus or failed lookups and act as a last resort when every primary fails.

1. Open **VPN & Routes → Settings → Latency limit** (and **Backup latency limit**). Write down the current values. Upgrades keep your saved `max_rtt_ms` and fill `backup_max_rtt_ms` with `600` ms (or your stored `max_rtt_ms` if higher).
2. If no routes work, select a nearby VPN city if your provider allows it. Check the measured times in **Events**. For example, “109 ms (median), over the 90 ms limit” means the route responded but exceeded the primary limit by about 19 ms. Routes between `max_rtt_ms` and `backup_max_rtt_ms` remain usable as backups (shown with a **Backup** marker). If the console offers **Raise the limit to 120 ms**, selecting it only prepares the change.
3. Choose **Save**. Allow time for the next tunnel attempt and route tests. Once a tunnel is active, return to setup and choose **Verify fresh lookup through VPN**. You can also use **Trace** on the VPN page.
4. If lookups work but feel slow, lower the limit in small steps and retest. To undo a change, restore the previous value and save.

A higher limit allows slower routes. It cannot fix a failed handshake, dropped probes, a route that fails the DNSSEC data probe (including the root `DNSKEY` set over 1232 bytes), a `bogus_data` quarantine, or an operator/network overlap. Keep the three-hop policy and VPN requirement enabled.

### Quarantined routes (`bogus_data`)

When a lookup fails local DNSSEC validation, Blind Compass retries it over a route with different operators. If the second route validates the answer, the first route is reported. After **3** reports within **10 minutes**, that route is quarantined **engine-wide** (across tunnel rotations) for 5 minutes and shown as `bogus_data` on **VPN & Routes**.

## 3. Verifying fail-closed (kill-switch) behavior

Never assume the kill switch works just because normal browsing works. Test it safely:

1. Temporarily disable your VPN profile(s) in **VPN & Routes** (or block outbound UDP to your VPN endpoint in your test setup).
2. Send a **fresh, uncached** external query to your Node (for example a random subdomain you have never queried):

   ```sh
   dig @192.168.1.50 uncached-check.example.com
   ```

   Expected result with default settings (no `--allow-direct-egress`): **`SERVFAIL`**. Local zone names and previously cached entries keep answering.
3. Re-enable your VPN profile and confirm external lookups recover (`NOERROR`).

## 4. Known behavior to keep in mind

- **Latency limits** — `upstream.max_rtt_ms` and `upstream.backup_max_rtt_ms` control primary and backup route eligibility. The retry timer (`upstream.retry_after`) for individual live queries is a separate setting.
- **DNSSEC validation:** Blind Compass validates DNSSEC locally by default (`dnssec.validate: true`). `upstream.require_dnssec` is retired and ignored; admission verifies that each route can carry DNSSEC data larger than 1232 bytes (including the root `DNSKEY` set). Run **Test DNSSEC** under **System → Diagnostics & support** to verify end to end.
- **Large relayed answers:** Relayed answers larger than about **4 KB** can still fail in the current implementation.
- **Rotation test:** To test make-before-break rotation manually (`blind-compassctl rotate` or **Rotate Exit Now**), make sure you have at least two available VPN endpoints.
