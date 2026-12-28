# Connect a Windows device

These steps change DNS only for the single Windows PC you select. Replace `192.168.1.50` with your Node's `BLIND_COMPASS_LAN_IP`.

## 1. Record your previous DNS settings

1. Open **Settings** -> **Network & internet**.
2. Select your active connection (**Wi-Fi** -> network properties, or **Ethernet**).
3. Next to **DNS server assignment**, note whether it says **Automatic (DHCP)** or **Manual**. If Manual, write down the existing IPv4/IPv6 DNS addresses.

*(Note: If you also have IPv6 DNS assigned automatically by your router, your PC may bypass IPv4-only Blind Compass until IPv6 DNS is either also configured or handled at your router.)*

## 2. Set Blind Compass as DNS (Windows 11 / 10)

1. Next to **DNS server assignment**, click **Edit**.
2. Choose **Manual**, turn on **IPv4**.
3. Set **Preferred DNS** to your Node's LAN IPv4 address (for example `192.168.1.50`).
4. Leave **DNS over HTTPS** set to **Off** unless you separately configured DoH TLS on Blind Compass.
5. Leave **Alternate DNS** blank for testing (putting a public DNS server there lets Windows bypass Blind Compass).
6. Click **Save**.

## 3. Verify

Open **PowerShell** and run:

```powershell
Clear-DnsClientCache
Resolve-DnsName example.com -Server 192.168.1.50
Resolve-DnsName example.com
```

Expected results:
- Both commands return IP address records (`A` / `AAAA`).
- In the Blind Compass console (**Queries** page, when **Query History** is enabled), `example.com` appears with your Windows PC's IP address.

## 4. Rollback

1. Return to **Settings** -> **Network & internet** -> your connection -> **DNS server assignment** -> **Edit**.
2. Switch back to **Automatic (DHCP)** (or re-enter the previous Manual addresses you recorded) and click **Save**.
3. In PowerShell, clear the cache:

   ```powershell
   Clear-DnsClientCache
   ```
