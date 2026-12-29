# Third-party notices

The [personal-use license](LICENSE) applies to IKELOS materials. The following software, fonts and data keep their separate terms. The inventory below covers the Go modules linked by the Linux binaries and the console’s runtime dependencies. Consult the lockfiles for build tools.

## Bundled components

- [Go standard library go1.26.0](notices/Go-standard-library.txt)
- [github.com/ameshkov/dnscrypt/v2 v2.4.0](notices/github.com_ameshkov_dnscrypt_v2.txt)
- [github.com/beorn7/perks v1.0.1](notices/github.com_beorn7_perks.txt)
- [github.com/cespare/xxhash/v2 v2.3.0](notices/github.com_cespare_xxhash_v2.txt)
- [github.com/cloudflare/circl v1.6.5](notices/github.com_cloudflare_circl.txt)
- [github.com/dustin/go-humanize v1.1.0](notices/github.com_dustin_go-humanize.txt)
- [github.com/google/btree v1.1.2](notices/github.com_google_btree.txt)
- [github.com/google/uuid v1.6.0](notices/github.com_google_uuid.txt)
- [github.com/jedisct1/go-minisign v0.3.2](notices/github.com_jedisct1_go-minisign.txt)
- [github.com/miekg/dns v1.1.74](notices/github.com_miekg_dns.txt)
- [github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822](notices/github.com_munnerz_goautoneg.txt)
- [github.com/prometheus/client_golang v1.25.0](notices/github.com_prometheus_client_golang.txt)
- [github.com/prometheus/client_model v0.6.3](notices/github.com_prometheus_client_model.txt)
- [github.com/prometheus/common v0.72.0](notices/github.com_prometheus_common.txt)
- [github.com/prometheus/procfs v0.22.0](notices/github.com_prometheus_procfs.txt)
- [github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec](notices/github.com_remyoudompheng_bigfft.txt)
- [golang.org/x/crypto v0.62.0](notices/golang.org_x_crypto.txt)
- [golang.org/x/net v0.65.0](notices/golang.org_x_net.txt)
- [golang.org/x/sys v0.51.0](notices/golang.org_x_sys.txt)
- [golang.org/x/text v0.45.0](notices/golang.org_x_text.txt)
- [golang.org/x/time v0.15.0](notices/golang.org_x_time.txt)
- [golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee](notices/golang.zx2c4.com_wireguard.txt)
- [google.golang.org/protobuf v1.36.12](notices/google.golang.org_protobuf.txt)
- [gopkg.in/yaml.v3 v3.0.1](notices/gopkg.in_yaml.v3.txt)
- [gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c](notices/gvisor.dev_gvisor.txt)
- [modernc.org/libc v1.80.1](notices/modernc.org_libc.txt)
- [modernc.org/mathutil v1.7.1](notices/modernc.org_mathutil.txt)
- [modernc.org/memory v1.12.1](notices/modernc.org_memory.txt)
- [modernc.org/sqlite v1.64.0](notices/modernc.org_sqlite.txt)
- [preact 10.29.8](notices/preact.txt)
- [@fontsource-variable/inter 5.3.2](notices/fontsource-variable_inter.txt)
- [@fontsource-variable/jetbrains-mono 5.3.1](notices/fontsource-variable_jetbrains-mono.txt)


## Bootstrap data and external services

Blind Compass includes signed [DNSCrypt directory snapshots](https://download.dnscrypt.info/resolvers-list/v3/) under `internal/upstream/bootstrap`, a [Mullvad server catalog snapshot](https://api.mullvad.net/app/v1/relays) under `internal/vpn/bootstrap`, an embedded [iptoasn.com](https://iptoasn.com/data/ip2asn-combined.tsv.gz) combined IP-to-ASN table snapshot (`2026-12-23 (UTC)`, noted as public-domain data in `internal/netasn/snapshot.txt` and `internal/netasn/gen/main.go`; no separate licence text file is bundled) under `internal/netasn`, and local filtering data under `internal/catalog/data`. The blocklist catalog also identifies services whose lists may be downloaded at runtime. Names identify their respective operators. No affiliation or endorsement is implied.

Review redistribution terms for each data source, embedded list, platform image and updated dependency before publishing a release. This inventory is not a clearance determination.
