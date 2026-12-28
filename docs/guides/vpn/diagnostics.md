# Connection diagnostics

If external lookups fail after configuring your VPN, diagnose the problem **without** bypassing the VPN or enabling `--allow-direct-egress`.

## 1. Check status from the console or CLI

Open **System -> Diagnostics & support** for the 7 health checks and sanitized support report (see [Support reports](../help/support-reports.md)), or open **Overview** and **VPN & Routes** to inspect:
- Active **Tunnel(s)** and **Exit** RTT
- Active 3-hop **Routes** (`Relay -> Resolver`)
- Recent in-memory diagnostic **Events**
- **Test server** (tries one **Server** without switching live traffic onto it)
- **Trace** (runs one real lookup skipping filter and cache, without saving it to **Query History**; refuses local/special-use names)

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
| `slow_routes` | At least half of the rejected routes exceeded the latency limit | [Check the fastest measured route](#tune-the-latency-limit) |
| `few_operators` | Your hop rules leave no valid `VPN -> Relay -> Resolver` triple | Check `exclude_operators`, custom stamps, or `require_distinct_jurisdictions` |
| `no_routes` | Eligible routes were tested but failed (loss, timeout, DNSSEC) | Run `bench` / inspect Events; try another VPN server |
| `stalled` | Tunnel connected earlier but stopped passing traffic | Rotate to another server (`rotate` / **Rotate Exit Now**) |
| `routes_lost` | Routes worked earlier, then all failed | Check network uplink and VPN provider status |

### Tune the latency limit

The limit applies to the median round trip of eight test lookups through the full route, including the VPN, relay and resolver in three-hop mode. A warning describes one rejected pair. Other pairs may still work. Check whether **VPN & Routes** shows an active tunnel with usable routes before changing anything.

1. Open **VPN & Routes → Settings → Latency limit**. Write down the current value. The default is **90 ms**. Upgrades keep your saved limit.
2. If no routes work, select a nearby VPN city if your provider allows it. Check the measured times in **Events**. For example, “109 ms (median), over the 90 ms limit” means the route responded but exceeded the limit by about 19 ms. If the console offers **Raise the limit to 120 ms**, selecting it only prepares the change. You can keep 90 ms and try another VPN exit instead.
3. Choose **Save**. Allow time for the next tunnel attempt and route tests. Once a tunnel is active, return to setup and choose **Verify fresh lookup through VPN**. You can also use **Trace** on the VPN page.
4. If lookups work but feel slow, lower the limit in small steps and retest. To undo a change, restore the previous value and save.

A higher limit allows slower routes. It cannot fix a failed handshake, dropped probes, missing DNSSEC validation when required or a conflict between operators. Keep the three-hop policy and VPN requirement enabled.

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

- **Latency limit** — `upstream.max_rtt_ms` controls route eligibility. The retry timer for individual live queries is a separate setting.
- **Large relayed answers:** Relayed answers larger than about **4 KB** can fail in the current implementation.
- **DNSSEC validation:** `upstream.require_dnssec` selects resolvers that advertise validation; Blind Compass does not perform independent local DNSSEC validation.
- **Rotation test:** To test make-before-break rotation manually (`blind-compassctl rotate` or **Rotate Exit Now**), make sure you have at least two available VPN endpoints.
