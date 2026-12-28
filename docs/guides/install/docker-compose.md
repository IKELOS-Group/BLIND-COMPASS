# Docker Compose installation

Docker Compose is the primary installation path on Linux.

> **Before images are published:** `ghcr.io/ikelos-group/blind-compass:0.1.0-alpha.1` is **not published yet**. Run `./install.sh --build` to build and start the local image.

## Host networking defaults in `compose.yaml`

`compose.yaml` uses Linux host networking so **Views**, blocking, and **Query History** see each real client IP without DNS port translation:

- Service name: `blind-compass`
- `network_mode: host`
- Non-root `user: "65532:65532"`, `read_only: true`, `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE]`, `security_opt: ["no-new-privileges:true"]`
- `command: ["--home-lan=${BLIND_COMPASS_LAN_IP:-auto}"]`
- Persistent named volume: `data:/var/lib/blind-compass`

## Choose your LAN address

Leave the default `auto` in place for a host with a single active home network connection. If the installer cannot choose, list your addresses on the Linux host.

```sh
ip -brief -4 address show up
```

Find the Ethernet or Wi-Fi address assigned by your home router. For example, if the line for `eth0` includes `192.168.1.50/24`, enter only `192.168.1.50`. Avoid Docker bridge addresses and `127.0.0.1`.

In the Compose directory, create `.env` from [`.env.example`](../../../.env.example) only if it does not already exist. Open it with your preferred text editor.

```sh
test -e .env || cp .env.example .env
nano .env
```

Change only `BLIND_COMPASS_LAN_IP=auto` to use your own address, save the file and rerun the installer. In nano, press Ctrl+O, Enter, then Ctrl+X. The original defaults are shown below.

```sh
BLIND_COMPASS_IMAGE=ghcr.io/ikelos-group/blind-compass:0.1.0-alpha.1
BLIND_COMPASS_LAN_IP=auto
BLIND_COMPASS_BUILD_VERSION=dev
```

If you cannot use host networking, see [Advanced networking](advanced-networking.md#bridge-networking).

## Option A — Build and start with the installer

From the repository root:

```sh
./install.sh --build
```

If you already ran `docker compose build`, `./install.sh --local` skips rebuilding. Running without flags uses `--pull missing` for future published images.

The installer runs these checks and startup steps.

1. Checks required local tools (`curl`, `openssl`, `grep`, `sed`, `tr`, `mktemp`).
2. Runs [`./scripts/preflight.sh`](../../../scripts/preflight.sh) (Docker Engine/Compose v2.20+, Linux arch, `compose.yaml`, LAN IPv4, ports `8053`/`53`, free space).
3. Builds the image for `--build`. Both `--build` and `--local` start the service using `docker compose up -d --no-build --pull never blind-compass`.
4. Waits up to 60 seconds for the container's current start logs to report `https://<LAN-IPv4>:8053` and a SHA-256 certificate fingerprint (**never** prints raw logs).
5. Uses `openssl s_client` to confirm the live TLS certificate matches that fingerprint, then checks `/api/v1/auth/session` using that certificate.
6. Prints the console URL, SHA-256 fingerprint, and comparison reminder.
7. If setup is still required:
   - In an **interactive terminal**, prints the one-time **Setup Token** from `blind-compassctl setup-token`.
   - In a **non-interactive shell**, prints only the command `docker compose exec blind-compass blind-compassctl setup-token` to run locally.

*(If the console does not become ready within 60 seconds, inspect `docker compose logs blind-compass`.)*

## Option B — Build and start directly with Docker Compose

You do not have to use `./install.sh`:

```sh
docker compose build && docker compose up -d --pull never
```

Read the console URL and SHA-256 fingerprint from the container logs, then retrieve the one-time **Setup Token** in a local terminal:

```sh
docker compose logs blind-compass
docker compose exec blind-compass blind-compassctl setup-token
```

## Persistent data volume

Keep the same Compose directory name across upgrades. Docker uses the project name to identify the volume. If setup unexpectedly starts again after moving folders, check the project name before creating a new administrator.

All state lives in `/var/lib/blind-compass` inside the named `data` volume (`vault.key`, `blind-compass.db`, `console-cert.pem`, `console-key.pem`, temporary `setup-token`, `backups/`, `zones/`, `lists/`, `filter-cache/`, and optional `logs/`). Configuration persists across restarts and upgrades. See [Backups and recovery](../operations/backups-and-recovery.md).

## Verification

```sh
docker compose ps
docker compose exec blind-compass blind-compassctl --version
```

Open `https://<BLIND_COMPASS_LAN_IP>:8053` from another device, compare the browser certificate's SHA-256 fingerprint with the terminal/log fingerprint, and sign in ([First-run and certificate verification](../getting-started/first-run-and-trust.md)).

## Stopping and rolling back

- **Stop (keep all data):**

  ```sh
  docker compose down
  ```

- **Restore test devices** to their previous DNS settings ([Device setup overview](../devices/index.md)).

Do **not** pass `-v` to `docker compose down` unless you intend to permanently erase the `data` volume (`vault.key` and `blind-compass.db`).
