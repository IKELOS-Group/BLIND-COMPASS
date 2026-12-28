# Connect a Linux device

Replace the example address `192.168.1.50` with your Node's `BLIND_COMPASS_LAN_IP`. Avoid editing `/etc/resolv.conf` directly on modern distributions, as network managers overwrite it.

## 1. Test without changing system DNS (recommended first)

Run a single lookup directly against your Node with zero host changes:

```sh
dig @192.168.1.50 example.com
```

Expected result: `status: NOERROR` with an `ANSWER SECTION`. (If `dig` is not installed, install `dnsutils` / `bind-utils` or use `resolvectl query`.)

## 2. Record your previous DNS settings (read-only)

If your system uses `systemd-resolved`:

```sh
resolvectl status
```

If your system uses NetworkManager:

```sh
nmcli connection show --active
nmcli connection show "YOUR_CONNECTION_NAME" | grep -E 'ipv4.dns|ipv4.ignore-auto-dns'
```

Write down the current `ipv4.dns` and `ipv4.ignore-auto-dns` values (or active DNS servers from `resolvectl status`).

## 3. Point one connection temporarily or per-profile

### Option A — Temporary test with `systemd-resolved` (resets on reconnect/reboot)

Find your interface name (for example `wlan0` or `eth0`) from `resolvectl status`, then run:

```sh
sudo resolvectl dns wlan0 192.168.1.50
sudo resolvectl default-route wlan0 yes
```

### Option B — NetworkManager GUI or `nmcli` (single profile only)

In your desktop **Network Settings**, open the active Wi-Fi/Ethernet connection -> **IPv4**:
- Switch **DNS** from **Automatic** to manual (turn off automatic DNS).
- Enter `192.168.1.50` and save. Reconnect the interface to apply.

## 4. Verify

```sh
resolvectl status
dig example.com
```

Confirm the lookup returns `NOERROR` and appears under **Queries** in the Blind Compass console (when **Query History** is enabled).

## 5. Rollback

- **If you used temporary `resolvectl`:**

  ```sh
  sudo resolvectl revert wlan0
  ```

- **If you used NetworkManager GUI:** Re-enable **Automatic** DNS, remove `192.168.1.50`, save, and reconnect Wi-Fi/Ethernet.
- **If you recorded custom `nmcli` values:** Restore those exact `ipv4.dns` and `ipv4.ignore-auto-dns` values and reconnect.
