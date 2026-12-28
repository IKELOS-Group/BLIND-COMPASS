# Native Linux installation

Docker Compose is the recommended installation path. Use native binaries only if you prefer running `blind-compassd` directly on Linux without Docker. The example `systemd` unit below has not been smoke-tested on a clean host yet.

## Differences from the Compose setup

- The existing daemon defaults `--control-addr` to **`127.0.0.1:8053` (plain HTTP on loopback)** and rejects a non-loopback `--control-addr` unless TLS is configured.
- With no configuration, DNS listens only on `127.0.0.1:5353`.
- No external database, kernel WireGuard module, or `/dev/net/tun` is needed.

## Build from source

Requires **Go 1.26 or later** (Node.js is only needed if you modify the embedded web UI):

```sh
make build
```

This produces two static binaries:
- `bin/blind-compassd` — the DNS daemon and embedded web console
- `bin/blind-compassctl` — the management CLI

## Quick local test (no permanent host changes)

To test safely without installing system users or services:

```sh
mkdir -p ./bc-data
./bin/blind-compassd --data-dir ./bc-data
```

In a second terminal, retrieve the Setup Token:

```sh
./bin/blind-compassctl setup-token --data-dir ./bc-data
```

Open `http://127.0.0.1:8053` on the same machine. Press `Ctrl+C` to stop. No host DNS settings or system accounts are modified.

For direct LAN access with a native build, stop the loopback test first. Then run `./bin/blind-compassd --data-dir ./bc-data --home-lan=auto` and use the same token command in the second terminal. Compare the browser certificate with the SHA-256 fingerprint printed on the host before entering anything. Use the native token command above even if the web page shows a Docker example.

## Optional `systemd` service (untested example)

For a long-running native Linux installation, the following pattern creates an unprivileged `blind-compass` user and uses `CAP_NET_BIND_SERVICE` so the daemon can bind port `53` without running as root:

```sh
sudo useradd --system --home-dir /var/lib/blind-compass --shell /usr/sbin/nologin blind-compass
sudo install -m 0755 bin/blind-compassd bin/blind-compassctl /usr/local/bin/
sudo install -d -m 0700 -o blind-compass -g blind-compass /var/lib/blind-compass
sudo ss -lntup 'sport = :53'   # Verify the address you plan to bind is free
```

Example `/etc/systemd/system/blind-compass.service` (not yet tested in CI or on a clean host):

```ini
[Unit]
Description=Blind Compass DNS
After=network-online.target
Wants=network-online.target

[Service]
User=blind-compass
Group=blind-compass
ExecStart=/usr/local/bin/blind-compassd --data-dir /var/lib/blind-compass
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/blind-compass
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Start the service and read the Setup Token:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now blind-compass
sudo -u blind-compass blind-compassctl setup-token
```

*(Because the unconfigured daemon binds `--control-addr` to `127.0.0.1:8053` without TLS, open it locally on the host or configure TLS before passing a LAN address to `--control-addr`. For direct LAN HTTPS out of the box, see [Docker Compose](docker-compose.md).)*

## Verification

```sh
systemctl status blind-compass
blind-compassctl status
```

## Rollback

To stop and remove the optional service without losing `/var/lib/blind-compass`:

```sh
sudo systemctl disable --now blind-compass
```

Restore any client devices that were pointed at this Node ([Device setup overview](../devices/index.md)). Back up `/var/lib/blind-compass/vault.key` together with `blind-compass.db` if you plan to reinstall later.
