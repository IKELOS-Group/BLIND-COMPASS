# Raspberry Pi (64-bit Linux ARM64)

> Multi-architecture `linux/arm64` builds are supported by `Dockerfile`, though physical ARM64 / Raspberry Pi hardware smoke testing and published ARM64 images are still pending.

## Prerequisites

- A Raspberry Pi running a **64-bit Linux** OS (for example, Raspberry Pi OS 64-bit, Debian, or Ubuntu Server 64-bit). Check with:

  ```sh
  uname -m
  ```

  Expected output: `aarch64`. (32-bit `armv7l` is not targeted for the 1.0 release.)
- Docker Engine and Docker Compose v2 installed.
- A static or DHCP-reserved LAN IPv4 address for the Pi (`BLIND_COMPASS_LAN_IP`).
- Mullvad or WireGuard VPN credentials ([Requirements](../getting-started/requirements.md)).

## SD card and storage notes

- By default, **Query History** is kept **in memory only** (`telemetry.ring_size: 2000`), avoiding continuous SD card writes from DNS lookups.
- Do **not** enable `persist_queries: true` on a microSD card unless you are comfortable with higher write wear or are using an SSD.
- Blocklist downloads are cached under `/var/lib/blind-compass/filter-cache/`.

## Installation

Follow the same [Docker Compose](docker-compose.md) steps on your Raspberry Pi:

1. Check that port `8053` (and port `53` if binding directly) are free:

   ```sh
   sudo ss -lntup 'sport = :53'
   sudo ss -lntup 'sport = :8053'
   ```

2. Build locally from source (no image is published yet — building on a Pi can take a few minutes):

   ```sh
   ./install.sh --build
   ```

   Or start directly without the installer:

   ```sh
   docker compose build
   docker compose up -d --pull never
   docker compose logs blind-compass
   docker compose exec blind-compass blind-compassctl setup-token
   ```

3. Open `https://<BLIND_COMPASS_LAN_IP>:8053` from another device on your LAN, verify the certificate SHA-256 fingerprint, configure your VPN, and test **one** device ([Quickstart](../getting-started/quickstart.md)).

## Performance note

If your Pi is far from your chosen VPN exit or route latency exceeds the default `90 ms` (`upstream.max_rtt_ms`), slower routes within `upstream.backup_max_rtt_ms` (default `600 ms`) can still act as **Backup Routes** for retries and last-resort failover, while a tunnel needs at least one primary route under `max_rtt_ms` to serve normally. Pick a closer VPN city/country or adjust the latency limits in [Connection diagnostics](../vpn/diagnostics.md#tune-the-latency-limits).

## Verification

- `docker compose ps` shows `blind-compass` running.
- Check CPU and memory usage gently with `docker stats --no-stream "$(docker compose ps -q blind-compass)"`.
- Confirm a single test device resolves both a local name (if configured) and an external name through the VPN.

## Rollback

1. Restore any test device's previous DNS settings ([Device setup overview](../devices/index.md)).
2. Stop the container without deleting your volume:

   ```sh
   docker compose down
   ```
