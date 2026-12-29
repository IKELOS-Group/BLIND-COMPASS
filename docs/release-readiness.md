# Preparing Blind Compass 1.0

Use prerelease versions until every release check below has evidence. The [release plan](release-plan.md) describes the intended behavior. Local checks below cover only the environments described. Keep the full release checklist separate.

## Local checks for 0.1.0-alpha.1

The Linux AMD64 candidate was built from source and tested on an isolated Docker network. The test published no host ports and used temporary volumes.

- The source archive passed a clean extraction and installation with `./install.sh --build`. The installer located the HTTPS console by IP and port. The certificate matched the startup fingerprint and survived a restart. The one-time token stayed out of service logs.
- Chromium created an administrator and resumed the VPN step after a refresh. It downloaded an encrypted backup, restored it on a fresh volume and signed in with the restored account.
- Automated tests use simulated providers. The desktop and mobile dashboard screenshots also use simulated traffic. No live VPN credentials were used.
- Both Linux ARM64 executables were cross-compiled. Physical ARM64 and a second device on a home LAN still need testing.

## Documentation outline

Publish these guides from repository Markdown to an IKELOS-branded GitHub Pages site. Keep the quickstart usable from the repository itself. Include prerequisites, copyable commands, screenshots, expected results, a way to verify success and a way to undo each change.

| Reader’s goal | Guides |
| --- | --- |
| Decide whether to install | How Blind Compass works, privacy limits, VPN requirements, hardware and software prerequisites |
| Set up the first device | Quickstart, first-run walkthrough, certificate verification, testing and rollback |
| Choose an installation | Docker Compose, Raspberry Pi, native Linux, advanced networking |
| Connect more devices | Windows, macOS, Linux, Android, iPhone and iPad, home routers |
| Configure the VPN | Mullvad, WireGuard and connection diagnostics |
| Control DNS | Protection profiles, filtering, exceptions and local DNS |
| Maintain the installation | Administration, upgrades, backups, recovery and rollback |
| Explore advanced features | Pairing, lookup archive, assistant, identity, API and automation |
| Resolve a problem | Troubleshooting, support reports, FAQ and reference |
| Understand permitted use | Personal-use license, third-party notices and attribution |

## Release checklist

Record the tested version, environment and result for each check. Use synthetic examples in published evidence.

- [ ] Install from scratch on Linux AMD64.
- [ ] Install from scratch on Linux ARM64.
- [ ] Open the console by LAN IP and port from another device, verify its certificate and complete setup without SSH forwarding.
- [ ] Test Mullvad and a generic WireGuard profile with a real provider.
- [ ] Verify local DNSSEC validation, the **DNSSEC** self-test, live ODoH key confirmation across two VPN exits, and primary/backup route failover against live resolvers.
- [ ] Interrupt the VPN. Confirm a fresh, uncached external lookup fails closed with default settings and recovers when service resumes.
- [ ] Time a beginner getting one device working within [15 minutes](adr/0003-first-device.md#acceptance-target) with VPN credentials ready.
- [ ] Restore a portable encrypted backup on a clean machine without access to the original volume.
- [ ] Upgrade and roll back, confirming configuration and DNS service after each operation.
- [ ] Have someone independently follow the published instructions on a clean installation.
- [ ] Review source, test data, generated assets and guides for internal infrastructure references.
- [ ] Review third-party licensing and accompanying notices.
- [ ] Complete legal review of the personal-use license.
- [ ] Verify release artifacts, checksums, signatures and software bill of materials.
