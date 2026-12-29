# Frequently asked questions

### Is Blind Compass open source?

No. Blind Compass is **source-available** software under the **IKELOS Personal Use License 1.0** draft in [`LICENSE`](../../../LICENSE) for individual households and personal homelabs. Commercial, business, institutional, and redistribution rights are reserved to IKELOS Group. See [Personal use and licensing](../legal/licensing.md).

### Why do I need a VPN account?

Without a VPN **Tunnel**, your ISP can see which DNS resolver you contact and traffic patterns tied to your home IP address. Blind Compass uses a VPN **Exit** as Hop 1, a **Relay** as Hop 2, and a **Resolver** as Hop 3 — operated by three different parties — and fails closed (`SERVFAIL`) rather than sending outside lookups over your regular internet connection.

### Can I pull a prebuilt Docker image right now?

Not yet. Images on `ghcr.io/ikelos-group/blind-compass` are **unpublished**. Until publication, build locally from source with:

```sh
./install.sh --build
```

Alternatively, run `docker compose build && docker compose up -d --pull never`.

### Do I need an SSH tunnel to open the setup console?

No — with `compose.yaml` (`--home-lan`), you open `https://<BLIND_COMPASS_LAN_IP>:8053` directly from another device on your home network and verify its SHA-256 certificate fingerprint against your Docker host before signing in. *(Running the native binary without `--home-lan` defaults `--control-addr` to `127.0.0.1:8053` HTTP until TLS is configured.)*

### Do I need to change my router?

No — start with **one** test device first and record its previous DNS settings so you can undo immediately. Router changes are optional, manual, and only recommended after your first device works reliably.

### Does Blind Compass require root or `/dev/net/tun`?

No. WireGuard runs completely in userspace (`wireguard-go` + gVisor `netstack`). The container runs as non-root user `65532:65532` with dropped capabilities (adding only what is needed to bind your chosen ports).

### Does Blind Compass save every website I visit to disk?

By default (**Standard**), **no**: it keeps only the most recent `2,000` queries in memory (`telemetry.ring_size: 2000`), cleared on restart. Select **Maximum privacy** (`disable_history: true`) to keep no individual query history at all. Persistent logging (`logs/queries.jsonl`, default `7` days retention) is strictly opt-in.

### Does Blind Compass phone home or require an IKELOS account?

No. No activation, license keys, IKELOS accounts, or usage telemetry are required ([ADR-0001](../../adr/0001-personal-use.md)).

### Can I use it on a Raspberry Pi?

64-bit Linux ARM64 (`aarch64`) builds are supported by the `Dockerfile`, though physical ARM64 / Raspberry Pi hardware smoke testing and published ARM64 images are still pending. See [Raspberry Pi](../install/raspberry-pi.md).

### What happens if my VPN goes down?

Fresh outside lookups fail closed with `SERVFAIL`. Your local zones and valid/stale cached answers (up to `stale_max_age`, default `24h`) keep answering.

### Does Blind Compass validate DNSSEC itself?

Yes, by default (`dnssec.validate: true`). Blind Compass verifies signatures locally instead of trusting the upstream resolver’s `AD` bit. Forged or broken answers return `SERVFAIL` with an Extended DNS Error, and stale cache entries never replace a bogus answer. See [Troubleshooting](troubleshooting.md#a-site-fails-with-servfail-because-its-dnssec-is-broken) if a website breaks its own DNSSEC records.

### What is a Backup Route?

A slower route that passes every check except the primary latency limit (`upstream.max_rtt_ms`, default `90` ms) while staying within `upstream.backup_max_rtt_ms` (default `600` ms). It carries no normal traffic; Blind Compass uses it to retry bogus or failed answers over different operators, and as a last resort if every primary route fails.

### Does Blind Compass support Oblivious DoH (ODoH)?

Yes. Enable `odoh` alongside `dnscrypt` under **VPN & Routes → Settings → Advanced**, and tune `upstream.odoh_share` (default `50%`, or `0` to disable). Before ODoH starts, two VPN exits in different networks must fetch the same target key `2` to `10` minutes apart. ODoH is suspended when direct egress is used.
