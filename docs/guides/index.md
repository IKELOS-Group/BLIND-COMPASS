# IKELOS Blind Compass guides

[Start with one device](getting-started/quickstart.md) or [find a fix](help/troubleshooting.md). If a term is unfamiliar, check the [glossary](../../GLOSSARY.md).

This is an unreleased alpha. Build the container locally and keep a copy of your original DNS settings. The [release checklist](../release-readiness.md) tracks testing that still needs to happen.

## 1. Decide whether to install

- [How Blind Compass works](getting-started/how-it-works.md) — The 3-hop privacy model, what each party sees, and honest privacy limits.
- [Requirements and VPN prerequisites](getting-started/requirements.md) — What you need before downloading anything: VPN account, hardware, OS, Docker/Compose, ports, and storage.

## 2. Set up your first device

- [Quickstart](getting-started/quickstart.md) — Step-by-step path from zero to one working test device (target: 15 minutes with VPN credentials ready, pending timed test).
- [First-run walkthrough and certificate verification](getting-started/first-run-and-trust.md) — Opening `https://<BLIND_COMPASS_LAN_IP>:8053`, comparing the SHA-256 fingerprint, using the one-time Setup Token, and completing the setup wizard.

## 3. Choose an installation

- [Docker Compose](install/docker-compose.md) — Default Linux installation using `compose.yaml`, `BLIND_COMPASS_LAN_IP`, host networking, and local source builds before image publication.
- [Raspberry Pi](install/raspberry-pi.md) — Running Blind Compass on 64-bit Linux ARM64 Raspberry Pi hardware.
- [Native Linux](install/native-linux.md) — Building and running `blind-compassd` and `blind-compassctl` directly on Linux.
- [Advanced networking](install/advanced-networking.md) — Bridge networking, local reverse proxies (`--allowed-host`), port conflicts, and the CLI-only `--allow-direct-egress` override.

## 4. Connect more devices

- [Device setup overview](devices/index.md) — Safe rollout rule: test one device, record previous settings, verify, and know how to undo.
- [Windows](devices/windows.md)
- [macOS](devices/macos.md)
- [Linux](devices/linux.md)
- [Android](devices/android.md)
- [iPhone and iPad](devices/ios.md)
- [Home routers](devices/routers.md) — Only after your first test device succeeds.

## 5. Configure the VPN

- [Mullvad](vpn/mullvad.md) — Built-in Mullvad server catalog, single device key, and geographic filters.
- [WireGuard](vpn/wireguard.md) — Generic `.conf` profiles, IP-literal endpoints, operators, and `rotate` vs `scatter` mode.
- [Connection diagnostics](vpn/diagnostics.md) — Testing tunnels without bypassing the VPN, kill-switch behavior, route quarantine, and tracing lookups.

## 6. Control DNS

- [Protection profiles, filtering, and exceptions](dns/filtering.md) — Choose a profile, check list downloads, customize rules and set query history preferences.
- [Local DNS](dns/local-dns.md) — Zones, split-horizon Views, Reverse Resolvers, and the Query Simulator.

## 7. Maintain the installation

- [Migrate existing DNS settings](operations/migration.md)
- [Administration](operations/administration.md) — Console basics, accounts, API tokens, TLS certificate replacement, cache, and metrics.
- [Backups and recovery](operations/backups-and-recovery.md) — Download an encrypted backup and restore it on a replacement machine.
- [Upgrades and rollback](operations/upgrades-and-rollback.md) — Backing up first, deliberate upgrades, verification, and rolling back.

## 8. Explore advanced features

These features are optional and are not needed for your first household device:

- [Pairing](advanced/pairing.md) — Running a Primary and Secondary Node as one DNS service.
- [Lookup Archive and Assistant](advanced/archive-and-assistant.md) — External lookup history storage and read-only self-hosted language model queries.
- [Identity (OIDC and SCIM)](advanced/identity.md) — Signing administrators in through an external identity Realm.
- [API and automation](advanced/api-and-automation.md) — `blind-compassctl`, declarative YAML GitOps, REST API scopes, Prometheus `/metrics`, and `import`.

## 9. Resolve a problem

- [Troubleshooting](help/troubleshooting.md) — Fixes for certificate mismatches, port conflicts, quarantined routes, `SERVFAIL`, and more.
- [Support reports](help/support-reports.md) — Run diagnostics, preview the sanitized report and review it before sharing.
- [FAQ](help/faq.md) — Short answers to common beginner questions.
- [Reference](help/reference.md) — CLI flags, subcommands, environment variables, ports, data directory layout, YAML sections, and defaults.

## 10. Understand permitted use

- [Personal-use license, third-party notices, and attribution](legal/licensing.md) — Source-available IKELOS Group Personal Use terms (not open source), household boundaries, and current repository status.

## Planning documents

- [Release plan](../release-plan.md)
- [Release readiness checklist](../release-readiness.md)
- [Architecture decision records](../adr/0001-personal-use.md) (see `docs/adr/` for the decision history)
