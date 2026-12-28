# Connect devices to Blind Compass

Always test **one device first** before changing other devices or your home router.

## Safe rollout workflow

1. **Confirm your Node is ready:** Verify your VPN **Tunnel** is up and an outside lookup succeeds **through the tunnel** (see [Connection diagnostics](../vpn/diagnostics.md)). Confirm your LAN DNS listener is enabled on `<BLIND_COMPASS_LAN_IP>:53` and allows your home network CIDR.
2. **Record the device's previous DNS settings:** Write down whether DNS is currently set to **Automatic (DHCP)** or custom IP address(es).
3. **Point only that device** at `<BLIND_COMPASS_LAN_IP>` (replace the example `192.168.1.50` with your Node's real LAN IPv4 address).
4. **Verify two things:**
   - The device resolves an external site (for example `example.com`) and loads pages normally.
   - Open the **Queries** page in the Blind Compass console (when **Query History** is enabled) and confirm the lookup arrived from your test device's IP address.
5. **Know how to undo it:** Restore the recorded DNS setting (usually **Automatic / DHCP**) if anything stops working.

> **Do not enter a port number in OS DNS settings.** Devices send DNS to UDP/TCP port `53` automatically. Do **not** enter `8053` (the web console port).

## Platform guides

- [Windows](windows.md)
- [macOS](macos.md)
- [Linux](linux.md)
- [Android](android.md)
- [iPhone and iPad](ios.md)
- [Home routers](routers.md) *(Only after your single-device test succeeds.)*
