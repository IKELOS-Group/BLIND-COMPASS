<p align="center"><img src="assets/branding/compass.svg" width="92" height="92" alt="Blind Compass"></p>

# IKELOS Blind Compass

**Private DNS for your home network.** Run Blind Compass on a Linux server or a 64-bit Raspberry Pi. It answers local names, filters unwanted domains and routes external DNS queries through a VPN and an anonymizing relay.

[Set up one device](docs/guides/getting-started/quickstart.md) · [Browse the guides](docs/guides/index.md) · [Check release readiness](docs/release-readiness.md)

![Blind Compass dashboard with fictional traffic and connection data](assets/screenshots/dashboard.png)

## Before you start

This is an **unreleased alpha** for personal use. Build from the checkout until signed container images are available. Keep your router’s current DNS settings while you test.

You need a Linux AMD64 or ARM64 host, Docker Engine with Compose 2.20 or later, a stable home network address and a Mullvad device key with tunnel addresses or a WireGuard profile with an IP endpoint. Allow TCP 8053 from your management device and TCP and UDP 53 from the devices you choose. Keep these ports off the public internet.

## Try it at home

In the folder containing `compose.yaml`, run this on the Linux host. The installer checks the machine, builds from source and starts the service. The first build needs internet access and can take several minutes.

```sh
./install.sh --build
```

Open the HTTPS address printed by the installer, for example **https://192.168.1.50:8053**, from another device on your home network. No SSH tunnel is needed. Compare the certificate fingerprint before entering the one-time setup token. The [quickstart](docs/guides/getting-started/quickstart.md) walks through VPN setup, a test lookup and how to undo your changes.

Prefer to run Compose directly? See [manual installation](docs/guides/install/docker-compose.md). For port conflicts or connection errors, start with [troubleshooting](docs/guides/help/troubleshooting.md).

## What happens to a lookup?

![A local answer stays on the appliance. An external lookup passes through a VPN exit, relay and resolver.](assets/diagrams/lookup.svg)

Blind Compass checks local zones, filters unwanted domains and cached answers first. For a fresh external answer the default route uses three hops run by different operators on distinct networks (separate ASNs and `/24` or IPv6 `/48` subnets). The VPN sees your connection, the relay passes on an encrypted lookup and the resolver sees the requested name. Blind Compass validates DNSSEC signatures itself by default instead of trusting the resolver, and rejects forged or broken answers with `SERVFAIL`. Without a verified tunnel and at least one primary route plus a backup or second route from different operators, the default configuration refuses fresh external lookups. Local records and eligible cached answers can still work.

This protects DNS lookups. It does not route your browser traffic through a VPN. Devices with their own encrypted DNS settings may bypass the appliance. Read [what each party can see](docs/guides/getting-started/how-it-works.md).

## What you can do

| Goal | Start here |
| --- | --- |
| Connect a laptop, phone or home router | [Device instructions and rollback](docs/guides/devices/index.md) |
| Set up private resolution | [Mullvad](docs/guides/vpn/mullvad.md) or [WireGuard](docs/guides/vpn/wireguard.md) |
| Block ads or give a local device a name | [Filtering](docs/guides/dns/filtering.md) and [local DNS](docs/guides/dns/local-dns.md) |
| Move existing DNS settings | [Import and validate a configuration](docs/guides/operations/migration.md) |
| Manage the appliance | [Administration](docs/guides/operations/administration.md), [backups](docs/guides/operations/backups-and-recovery.md) and [upgrades](docs/guides/operations/upgrades-and-rollback.md) |
| Explore advanced features | [Pairing](docs/guides/advanced/pairing.md), [lookup archive](docs/guides/advanced/archive-and-assistant.md) and [identity](docs/guides/advanced/identity.md) |

[Mobile console screenshot](assets/screenshots/mobile.png) · [FAQ](docs/guides/help/faq.md) · [Glossary](GLOSSARY.md) · [Report a security concern](SECURITY.md)

## Personal use and contributions

Blind Compass is source-available under the [IKELOS Personal Use License 1.0 draft](LICENSE), pending legal review. Household use and personal homelabs are covered. Business or organizational use, paid services and redistribution require separate permission from IKELOS Group. See [trademarks](TRADEMARKS.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [contribution terms](CONTRIBUTING.md).
