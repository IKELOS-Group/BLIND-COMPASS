# Changelog

## 0.1.0-alpha.1 (unreleased)

First personal-use source snapshot of IKELOS Blind Compass. Includes a local DNS server, userspace WireGuard, relayed upstream queries, filtering, a web console and command-line administration. The migration command is now `blind-compassctl import`. Existing `import-ikelos` commands remain compatible.

- Start the non-root Compose service with the installer and open the console directly on the LAN over HTTPS.
- Resume the five-step setup wizard, verify VPN routing and test a single device before switching the router.
- Validate DNSSEC locally by default instead of trusting the upstream resolver’s `AD` bit. Bogus answers return `SERVFAIL` with an Extended DNS Error and are never replaced by stale cache entries. Configure `dnssec.validate`, `trust_anchors`, and `negative_trust_anchors` under **System → Cache & logging** (admin scope required).
- Retire `upstream.require_dnssec` and `asn` fields in configs (still accepted, ignored). Route admission now verifies that routes carry DNSSEC data larger than 1232 bytes (including the root `DNSKEY` set).
- Enforce distinct operator, routed ASN (from an embedded `iptoasn.com` table), and `/24` (IPv6 `/48`) subnet across VPN exit, relay, and resolver.
- Add primary and backup routes: a tunnel serves once it has one primary route within `upstream.max_rtt_ms` (default 90 ms) and a route with different operators that may be a backup within `upstream.backup_max_rtt_ms` (default 600 ms). Minimum `upstream.pool_size` is now 2.
- Support Oblivious DoH (ODoH) as a first-class protocol with `upstream.odoh_share` (default 50%). Target keys require confirmation from two VPN exits in different networks minutes apart, and ODoH is suspended on direct egress.
- Quarantine routes that return forged data (3 bogus answers within 10 minutes, engine-wide) as `bogus_data` on the Routes page.
- Slow-route warnings show the measured median and the configured limit. The default remains 90 ms.
- Show DNSSEC verdict badges and Extended DNS Error codes in **Queries**, **Search**, and **Overview**; add verdict filters and a **Domains failing validation** tab in **Search**; add validated chain and retry details to **Trace**; add a **DNSSEC** health check and self-test under **System → Diagnostics & support**; and mark backup routes on **VPN & Routes**.
- Automatically add `verdict`, `do`, `cd`, `ad`, and `ede` columns to the ClickHouse Lookup Archive, and export `blind_compass_dnssec_*` and `blind_compass_backup_route_answers_total` Prometheus metrics.
- Choose a protection profile and query history policy. Preview a local support report before sharing.
- Download a portable encrypted backup or restore it during first run.

See the [release checklist](docs/release-readiness.md) for outstanding validation. No stable release has been published.
