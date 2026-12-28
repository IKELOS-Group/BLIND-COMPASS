# Connect a macOS device

Replace the example address `192.168.1.50` with your Node's `BLIND_COMPASS_LAN_IP`.

## 1. Record your previous DNS settings

1. Open **System Settings** -> **Network**.
2. Select your active connection (for example **Wi-Fi** or **Ethernet**) and click **Details...**.
3. Open **DNS** in the sidebar.
4. Write down any listed DNS servers. (If the list is empty or greyed out, macOS is using DHCP automatic DNS from your router.)

## 2. Set Blind Compass as DNS

1. Under **DNS Servers**, click **`+`**.
2. Enter your Node's LAN IPv4 address (for example `192.168.1.50`).
3. Do **not** add a public fallback resolver during testing, or macOS may send queries there instead.
4. Click **OK** (and **Apply** if shown).

## 3. Verify

Open **Terminal** and run:

```sh
scutil --dns | head -n 40
dig @192.168.1.50 example.com
dig example.com
```

Expected results:
- `scutil --dns` shows your Node's IP address as a nameserver.
- Both `dig` commands return answers (`status: NOERROR`).
- Open the Blind Compass console (**Queries** page, when **Query History** is enabled) and confirm `example.com` appears from your Mac's IP address.

*(Note: iCloud Private Relay in Safari can bypass local DNS settings for Safari traffic.)*

## 4. Rollback

1. Return to **System Settings** -> **Network** -> your connection -> **Details...** -> **DNS**.
2. Select your Blind Compass IP and click **`-`** to remove it (restoring DHCP automatic DNS), or re-enter the previous addresses you recorded.
3. Click **OK**.
4. Flush macOS DNS cache (optional):

   ```sh
   sudo dscacheutil -flushcache
   sudo killall -HUP mDNSResponder
   ```
