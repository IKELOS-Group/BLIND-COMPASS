# Changelog

## 0.1.0-alpha.1 (unreleased)

First personal-use source snapshot of IKELOS Blind Compass. Includes a local DNS server, userspace WireGuard, relayed upstream queries, filtering, a web console and command-line administration. The migration command is now `blind-compassctl import`. Existing `import-ikelos` commands remain compatible.

- Start the non-root Compose service with the installer and open the console directly on the LAN over HTTPS.
- Resume the five-step setup wizard, verify VPN routing and test a single device before switching the router.
- Slow-route warnings show the measured median and the configured limit. The default remains 90 ms.
- Choose a protection profile and query history policy. Preview a local support report before sharing.
- Download a portable encrypted backup or restore it during first run.

See the [release checklist](docs/release-readiness.md) for outstanding validation. No stable release has been published.
