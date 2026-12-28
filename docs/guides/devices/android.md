# Connect an Android device

Android menu names vary slightly between Pixel, Samsung, and other manufacturers. Replace `192.168.1.50` with your Node's `BLIND_COMPASS_LAN_IP`.

## 1. Check Private DNS and record current settings

1. Open **Settings** -> **Network & internet** (or **Connections**) -> **Private DNS**.
   - If it is set to a custom hostname (DNS-over-TLS), Android will **bypass** your LAN DNS. Write down the current Private DNS setting so you can restore it later.
   - For testing with standard LAN DNS on port `53`, temporarily switch **Private DNS** to **Off**.
2. Open **Wi-Fi**, tap the gear icon next to your home network, and note whether **IP settings** is set to **DHCP** (the usual default) or **Static**. If Static, write down the IP address, gateway, prefix length, and DNS servers.

## 2. Set Blind Compass as DNS on your home Wi-Fi

1. In your home Wi-Fi network settings, tap **Edit** (pencil icon) -> **IP settings**.
2. Change **DHCP** to **Static**.
3. Keep the device's current **IP address**, **Gateway**, and **Network prefix length** unchanged (or assign a DHCP reservation on your router later so the IP cannot collide).
4. Set **DNS 1** to your Node's LAN IPv4 address (for example `192.168.1.50`).
5. Clear **DNS 2** (leaving a public fallback lets Android bypass Blind Compass).
6. Tap **Save**.

## 3. Verify

1. Open a browser on the phone and load a site such as `example.com`.
2. Open the Blind Compass console (**Queries** page, when **Query History** is enabled) from another device and confirm queries from your Android phone's IP address appear.

*(Note: Android only uses this DNS on that specific Wi-Fi network, not on mobile data.)*

## 4. Rollback

1. Open **Wi-Fi** -> gear icon next to your home network -> **Edit** -> **IP settings**.
2. Switch back to **DHCP** (or re-enter your previously recorded Static settings) and tap **Save**.
3. Restore your previous **Private DNS** setting if you changed it.
