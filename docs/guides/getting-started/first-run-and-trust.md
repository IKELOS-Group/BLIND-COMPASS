# First-run walkthrough and certificate verification

Blind Compass serves its console directly over HTTPS on port `8053` at your selected LAN IPv4 address (`--home-lan`), so you can set it up from a browser on another device **without** an SSH tunnel, a reverse proxy, a domain name, or working DNS first.

## Why your browser shows a security warning

A fresh Node cannot have a publicly trusted certificate for a private LAN IP like `192.168.1.50`. With `--home-lan`, `blind-compassd` generates and persists a **unique self-signed HTTPS certificate** (`console-cert.pem` and `console-key.pem` inside `/var/lib/blind-compass`) covering that IPv4 address. It renews automatically if the IP changes or fewer than 30 days remain.

Verify its **SHA-256 fingerprint** once before entering credentials so you know you are talking to your own Node.

## Step 1 — Read the local fingerprint

When you run `./install.sh --build`, the installer does the following.

1. Reads the console URL (`https://<LAN-IPv4>:8053`) and SHA-256 fingerprint from the current container start's logs (it **never** prints raw logs).
2. Connects with `openssl s_client` to confirm the live TLS certificate matches that logged fingerprint, then checks `/api/v1/auth/session` using that exact certificate.
3. Prints the verified console URL and formatted **SHA-256 fingerprint**.

If you started the container directly with `docker compose up -d --pull never`, read the URL and fingerprint line from:

```sh
docker compose logs blind-compass
```

To inspect the persisted certificate file directly (read-only), copy it temporarily out of the container:

```sh
docker compose cp blind-compass:/var/lib/blind-compass/console-cert.pem ./console-cert.pem
openssl x509 -in ./console-cert.pem -noout -fingerprint -sha256
```

*(You can also pass `--ca-file ./console-cert.pem` after a `blind-compassctl` API subcommand, or `--cacert ./console-cert.pem` to `curl`, for verified CLI access. Remove the temporary copy afterward if you no longer need it — do not commit it to Git.)*

## Step 2 — Compare with the browser certificate

Open `https://<BLIND_COMPASS_LAN_IP>:8053` from another device on your home network, then inspect the certificate **before** entering your Setup Token or password:

- **Chrome / Edge / Brave:** Click **Not secure** (or the warning/tune icon) -> **Connection is not secure** -> **Certificate is not valid** -> **Details** -> **SHA-256 Fingerprint**.
- **Firefox:** Click **Advanced** -> **View Certificate** (or padlock -> **Connection not secure** -> **More Information** -> **View Certificate**) -> **Fingerprints** -> **SHA-256**.
- **Safari (macOS):** Click **Show Details** -> **view the certificate** -> expand **Details** -> **SHA-256**.

Ignore colons/spaces and uppercase vs lowercase.

- **Match:** Proceed to the **First-run setup** sign-in screen.
- **Mismatch:** **STOP.** Do not enter your Setup Token or password. Double-check `BLIND_COMPASS_LAN_IP` and confirm no other host or proxy is answering on port `8053`.

*(You can replace the self-signed certificate later under **System -> Listeners & TLS** — see [Administration](../operations/administration.md).)*

## Step 3 — Use the one-time Setup Token

The **Setup Token** prevents another device on your LAN from claiming a fresh Node first. It is **never** written to service logs, URLs, or support reports.

- **Interactive terminal:** `./install.sh --build` prints the Setup Token only when both stdin and stdout are interactive and setup is still required.
- **Non-interactive shell or manual Compose start:** The first-run screen includes a copyable command to run in a local terminal inside the Compose project directory:

```sh
docker compose exec blind-compass blind-compassctl setup-token
```

Enter the token alongside your new administrator username and password (**minimum 10 characters**). Once the first administrator is saved, the `setup-token` file is removed and the token is permanently invalidated.

## Step 4 — Complete the 5-step setup wizard

![Welcome and preflight checks on an isolated test network](../../../assets/screenshots/welcome.png)

Your network address and free space will differ from this example. After creating the administrator account, the **Setup wizard** (`#/setup`) walks you through five steps:

1. **Welcome** — VPN prerequisite reminder and daemon preflight checks (Blind Compass never stops host services or changes the host network).
2. **VPN** — Add **Mullvad** or **Other WireGuard** (upload/paste `.conf` or enter fields manually), then click **Verify fresh lookup through VPN**. Lookups over `--allow-direct-egress` are rejected and cannot pass this step.
3. **DNS & privacy** — Review the suggested LAN listen IP, port (`53`), and allowed CIDR networks; pick a **Protection profile** (check list download readiness) and **Query history privacy** mode; check **I confirm enabling DNS on this LAN address and network** and click **Confirm & enable LAN DNS**.
4. **Device test** — Save your test device type and previous DNS settings, point that single device at Blind Compass, and click **Confirm lookup reached Blind Compass** (checks client IP timestamp only; domain names are not recorded by this check).
5. **Router (optional, unlocks after device test)** — Optionally record the router's previous DHCP DNS, follow manual LAN/DHCP DNS and rollback steps, and click **Finish setup**.

Progress is saved across browser closures and container restarts. If you leave before finishing, sign back in and click **Resume setup →** in the top banner (or **Dismiss** to hide it).

## Verification and reset

- After creating the administrator account, `docker compose exec blind-compass blind-compassctl setup-token` should report that the token file no longer exists.
- If you picked the wrong `BLIND_COMPASS_LAN_IP` before adding real data, run `docker compose down`, update `BLIND_COMPASS_LAN_IP` (or `.env`), and start again. Only pass `-v` to `docker compose down` if you intentionally want to wipe the `data` volume.
