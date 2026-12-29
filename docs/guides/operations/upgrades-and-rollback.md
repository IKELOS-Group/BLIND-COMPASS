# Upgrades and rollback

> Container images on `ghcr.io/ikelos-group/blind-compass` are **not published yet**. Until publication, build locally and restart with `./install.sh --build`. Use the same project directory and Compose project name so Docker reuses your data volume.

Always upgrade **deliberately** — never use unattended auto-updaters on your home DNS appliance.

## Before any upgrade

1. **Read the release notes** for breaking changes.
   - Older releases reject configurations that include a `dnssec` section. Upgrade both nodes of an HA **Pair** together.
   - Retired fields (`upstream.require_dnssec` and `relays[].asn` / `resolvers[].asn`) are still accepted and ignored on load.
   - Existing configs without `upstream.backup_max_rtt_ms` or `upstream.odoh_share` automatically use `600` ms (or your stored `max_rtt_ms` if higher) and `50%`.
   - If the **Lookup Archive** is enabled, the columns `verdict`, `do`, `cd`, `ad`, and `ede` are added automatically.
2. **Download a one-time portable backup** from **System -> Backups & recovery** (`.bcbak` stored off the Node — never commit it to Git). See [Backups and recovery](backups-and-recovery.md).
3. **Create a pre-upgrade backup on the Node** using the [console or Bash instructions](backups-and-recovery.md#pre-upgrade-and-scheduled-local-backups).
4. **Record the version** and keep the old archive or Git revision. Local builds report `dev` by default.

   ```sh
   docker compose exec blind-compass blind-compassctl --version
   # Only for Git checkouts
   git rev-parse --short HEAD
   ```

## Upgrading from source (before image publication)

1. Update your local checkout to the target release tag or commit.
2. Rebuild and start without pulling unpublished registry images:

   ```sh
   ./install.sh --build
   ```

   Alternatively, run `docker compose build && docker compose up -d --pull never`.

*(Your persistent `data` volume at `/var/lib/blind-compass` preserves configuration, `console-cert.pem`/`console-key.pem`, and local backups across upgrades.)*

## Upgrading with pinned images (after publication)

Once stable images are published to `ghcr.io/ikelos-group/blind-compass`:

1. Update the exact image version tag in `compose.yaml` (or `BLIND_COMPASS_IMAGE` in `.env`). Avoid floating tags like `latest` in household setups.
2. Run:

   ```sh
   docker compose pull
   docker compose up -d
   ```

*(Prereleases use explicit tags such as `1.1.0-beta.1` and do not move `latest`, major, or minor aliases.)*

## Post-upgrade verification

1. Check container status and version:

   ```sh
   docker compose ps
   docker compose exec blind-compass blind-compassctl --version
   ```

2. Sign in to the console (restarts clear in-memory sessions).
3. Open **System -> Diagnostics & support**, check all **8 health checks**, and run **Test DNSSEC**.
4. Confirm a test device resolves an external name through the VPN and a local name (if configured).

## Rolling back

1. **Switch back to the previous version:**
   - **Source build:** Check out the previous Git commit/tag, then run:

     ```sh
     ./install.sh --build
     ```

     Alternatively, run `docker compose build && docker compose up -d --pull never`.

   - **Published image (future):** Restore the previous exact version tag in `compose.yaml`/`.env` and run `docker compose up -d`.
2. **If configuration or data was affected**, restore your `.bcbak` backup under **System -> Backups & recovery**.
3. Repeat the post-upgrade verification checks above.

*(An end-to-end upgrade and rollback rehearsal on physical hardware remains a pre-1.0 checklist item in [release readiness](../../release-readiness.md).)*
