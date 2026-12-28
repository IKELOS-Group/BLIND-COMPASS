# IKELOS Blind Compass release plan

*Private DNS for your home network.*

This plan describes the intended release. It is not an installation guide.

## Distribution

Publish the full application as [reviewed source snapshots](adr/0002-release-source.md) for [personal use](adr/0001-personal-use.md). Credit IKELOS in the console, startup output, documentation and release artifacts. Use Blind Compass as the product name, `BLIND-COMPASS` as the repository name and `blind-compass` as the image name. Keep `blind-compassd` and `blind-compassctl` as the executable names.

Provide versioned Linux images for AMD64 and ARM64, including Raspberry Pi systems running 64-bit Linux. The Compose installation must preserve settings across upgrades and require no Go or Node.js toolchain, external database, SSH tunnel or reverse proxy. Use [host networking and a direct LAN console](adr/0004-direct-lan-console.md) for Linux. Document bridge networking and native installation separately.

## First run

Use the same sequence in the wizard and quickstart. Measure success against the [first-device target](adr/0003-first-device.md).

1. Explain the VPN requirement before the user downloads anything. List what they need from Mullvad or a WireGuard provider.
2. Offer a preflight check for Docker and Compose versions, CPU architecture, storage permissions, free space, network addresses, existing DNS services, port availability and VPN prerequisites. Explain how to resolve conflicts without stopping services or changing the host network.
3. Start Blind Compass with Compose. Show the console address using the machine’s LAN IP and port. Open it from another device and create the administrator account.
4. Configure the VPN and verify a fresh external lookup through the tunnel. If it fails, explain how to diagnose it without bypassing the VPN.
5. Show the proposed DNS address, port, network and allowed devices in plain language. Let users adjust the settings, confirm them before enabling LAN DNS and choose blocking preferences.
6. Record one device’s previous DNS settings. Point it at Blind Compass, confirm that its lookup reached the appliance and show how to undo the change.
7. Offer whole-network instructions only after the device test succeeds. Include router rollback steps and leave all router changes to the user.

Keep pairing, the lookup archive, the self-hosted assistant, identity integration and automation in separate advanced guides.

## Release and support

Use GitHub Actions for builds and tests. Require maintainer approval before publishing a semantic version through GitHub Releases and GitHub Container Registry. Include release notes, checksums, signed images and a software bill of materials. Keep builds and distribution independent of private IKELOS services.

Pin Compose to an exact stable image such as `ghcr.io/ikelos-group/blind-compass:1.0.0`. Update major, minor and `latest` aliases only for stable releases. Keep prereleases on explicit tags such as `1.1.0-beta.1`. Document deliberate upgrades and how to roll them back.

Publish repository Markdown on GitHub Pages. Use Discussions for help, Issues for bugs and pull requests for proposed changes. Provide contribution and security reporting guides, a code of conduct, issue templates and the contributor agreement described in the [license decision](adr/0001-personal-use.md).

## Installation and setup

Offer a readable, optional `install.sh` that runs the preflight checks and starts the same Compose deployment as the manual guide. Display the direct console URL, certificate fingerprint and setup token in the local terminal. Keep the Compose files usable without the installer. Explain [how the console establishes trust](adr/0004-direct-lan-console.md#establishing-trust).

The intended console URL looks like `https://192.168.1.50:8053`. The setup page should include a copy button for the token retrieval command and explain that it runs in the Compose project directory on the Docker host.

```sh
docker compose exec blind-compass blind-compassctl setup-token
```

Save completed steps across browser closures and container restarts. Resume after sign-in once the administrator exists. Show the user which steps remain.

## Privacy and filtering

Offer Essential for known malware and phishing, Balanced for additional ad and common tracker blocking, Strict for broader filtering and Custom for individual selections. Recommend Balanced, explain the higher risk of broken sites with Strict and allow filtering to be disabled. Show whether selected lists have finished downloading.

| Query history setting | What the node keeps |
| --- | --- |
| Maximum privacy | No individual query history |
| Standard, recommended | The most recent 2,000 queries in memory only |
| Persistent | Opt-in disk storage with adjustable retention |

Keep the direct-egress override available only through the explicit startup flag `--allow-direct-egress`. Exclude it from the installer and wizard. Show a persistent warning while enabled. A successful direct lookup cannot satisfy the wizard’s VPN test.

## Help and recovery

Explain technical terms beside the settings they affect. Show separate checks for connectivity, tunnel health, private resolution, operator separation, list readiness, DNS listeners and storage. Generate sanitized support reports locally, let the administrator preview them and leave sharing to the user. Never upload reports automatically.

Provide guided [backup and restore](adr/0005-portable-backups.md), local backup scheduling, integrity verification and a backup before upgrades. Document a clean-machine restore alongside the upgrade and rollback procedure.

## Documentation and validation

Use the [documentation outline and release checklist](release-readiness.md) to track the work required before 1.0.0.

## Identity and delivery

Use the existing charcoal and cyan palette, local Inter and JetBrains Mono fonts, compass artwork and IKELOS attribution throughout the console and documentation. Support mobile administration and an optional light theme. The README should show the actual console using synthetic data, explain the privacy model visually and lead to a short installation path.

The first candidate is `0.1.0-alpha.1`. Follow the [ownership boundary](adr/0006-release-ownership.md) when preparing the source export, then verify deployment, onboarding, protection and diagnostics, recovery, documentation, automation and finally the [release checklist](release-readiness.md). Keep the migration command available as both `import` and `import-ikelos`.
