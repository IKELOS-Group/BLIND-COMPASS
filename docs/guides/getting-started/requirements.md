# Requirements and VPN prerequisites

Read this page before installing Blind Compass.

## 1. A VPN account (required for outside lookups)

Blind Compass does **not** include a VPN subscription and does **not** send outside DNS lookups over your regular internet connection by default. Without a working VPN profile, local names still work, but outside names return `SERVFAIL`.

Prepare **one** of the following:

- **Mullvad VPN (built-in catalog):**
  - A Mullvad device **WireGuard private key** and **assigned tunnel IP address(es)** (for example `10.x.x.x/32`).
  - Optional: countries or cities you want to use.
- **Generic WireGuard profile:**
  - A standard WireGuard `.conf` file (from providers such as ProtonVPN, IVPN, AirVPN, or a self-hosted WireGuard server) or its individual fields: private key, peer public key, tunnel address, and optional preshared key.
  - **The endpoint must be an IP address and port (e.g., `198.51.100.10:51820`), not a hostname.** Resolving a hostname would require plaintext DNS.
  - An **operator name (slug)** identifying who runs the VPN server so the three-operator rule can keep your VPN, **Relay**, and **Resolver** separate.

> **Two-Node tip:** In a **Pair**, a Mullvad key can be shared (each Node uses a separate half of the server list). For custom WireGuard profiles, create a **separate device key** for each Node so they do not disconnect each other.

## 2. Host hardware and software

| Component | Requirement |
| --- | --- |
| **Operating system** | Linux (`x86_64` / AMD64 or `aarch64` / 64-bit ARM64, including Raspberry Pi OS 64-bit) |
| **Runtime (recommended)** | Local Linux **Docker Engine** (not Docker Desktop) with **Docker Compose v2.20 or later** |
| **Installer tools** | `curl`, `openssl`, `grep`, `sed`, `tr`, `mktemp` (for `./install.sh`) and `docker`, `ip`, `ss`, `awk`, `df`, `timeout` (for `./scripts/preflight.sh`) |
| **Native build (optional)** | Go 1.26 or later (Node.js only if modifying the web UI) |
| **No extra host drivers** | No kernel WireGuard module, no `/dev/net/tun`, no `CAP_NET_ADMIN`, no external database |
| **Disk space** | Preflight warns if Docker storage has less than 256 MiB free; allow extra room when building images locally and storing cached blocklists or backups |

## 3. Network addresses and ports

- **Selected LAN IPv4 address (`BLIND_COMPASS_LAN_IP`):** Defaults to `auto` in `.env.example`, or set a static/DHCP-reserved IPv4 assigned to an active LAN interface (for example `192.168.1.50`).
- **Console port (TCP `8053`):** Serves the web console and API at `https://<BLIND_COMPASS_LAN_IP>:8053` in the Compose setup (or `http://127.0.0.1:8053` in the native binary default).
- **DNS port (UDP & TCP `53`):** Used when you enable LAN DNS for household devices. Unconfigured native runs listen only on `127.0.0.1:5353`.
- **Optional encrypted DNS ports:** DoT (`853/tcp`) and DoH (`443/tcp`) when TLS listeners are configured.
- **Outbound VPN traffic:** Allow outbound UDP to your VPN **Server** port (default `51820/udp` for Mullvad).

## 4. Preflight check (`./scripts/preflight.sh`)

`./install.sh` runs `./scripts/preflight.sh` automatically, or you can run it standalone without starting anything or changing your host network:

```sh
./scripts/preflight.sh
```

It checks:
- Local CLI tools, Linux OS, and `x86_64` / `aarch64` architecture
- Local Linux Docker Engine context (rejects Docker Desktop) and Compose v2.20+
- Readable `compose.yaml` and valid `docker compose config`
- Active LAN IPv4 addresses and `BLIND_COMPASS_LAN_IP`
- Existing listeners on TCP `8053` (fails if selected address conflicts; warns if `auto` overlaps) and TCP/UDP `53` (warns)
- Free space in Docker's storage directory (warns below 256 MiB)

## 5. Permitted use

Blind Compass is **source-available** software for **personal use**, not open source. Review [Personal use and licensing](../legal/licensing.md) and [`LICENSE`](../../../LICENSE) before deploying.

## Next step

Continue to the [Quickstart](quickstart.md).
