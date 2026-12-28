# Home routers (whole-network setup)

> **Stop — complete a single-device test first.**
>
> Do **not** change your router until **one** test device has been resolving names reliably through Blind Compass using the [Quickstart](../getting-started/quickstart.md) and you have verified it works after a VPN rotation. Blind Compass **never** modifies router settings automatically; all router changes remain your choice.

## What to change (DHCP / LAN DNS — not WAN DNS)

On most home routers there are **two** different DNS settings:

- **LAN / DHCP DNS (recommended):** Tells devices on your home network to ask Blind Compass (`<BLIND_COMPASS_LAN_IP>`) directly. You see individual device IPs in **Queries** and can use per-client **Views**.
- **WAN / Internet DNS (usually leave alone):** Tells the router itself which DNS server to use. If you point WAN DNS at Blind Compass, every device looks like it comes from the router's IP, and the router loses DNS if Blind Compass is stopped.

## 1. Record your router's current settings

Before changing anything:

1. Take a note or private screenshot of your router's **LAN / DHCP DNS** fields (Primary DNS, Secondary DNS, IPv6 DNS if present).
2. Confirm your Blind Compass host has a **DHCP reservation or static IP** matching `BLIND_COMPASS_LAN_IP` so its address cannot change after a reboot.
3. Make sure you know how to reach your router's admin page directly by IP address (for example `http://192.168.1.1`) even if DNS is temporarily down.

## 2. Point LAN / DHCP DNS at Blind Compass

Menu names vary by brand (UniFi, OpenWrt, pfSense/OPNsense, ASUS, TP-Link, Eero, etc.):

1. Open your router's **LAN** or **DHCP Server** settings.
2. Set **Primary DNS** (DNS Server 1) to your Node's LAN IPv4 address (for example `192.168.1.50`).
3. Leave **Secondary DNS** blank if you have only one Node — putting a public resolver like `1.1.1.1` or `8.8.8.8` there allows devices to bypass Blind Compass and leak lookups. *(For high availability without leaking, consider running a [Pair](../advanced/pairing.md) later.)*
4. Check whether your router advertises an **IPv6 DNS server (RDNSS / DHCPv6)**. If devices bypass Blind Compass over IPv6, either configure Blind Compass on an IPv6 LAN listener or disable router-advertised external IPv6 DNS on that VLAN.
5. Save and apply the router settings.

*(Devices pick up the new DNS when their DHCP lease renews, or after toggling Wi-Fi / reconnecting.)*

## 3. Verify

1. Reconnect one device (that was previously set to Automatic/DHCP).
2. Confirm it receives `<BLIND_COMPASS_LAN_IP>` as its DNS server.
3. Load a website and check **Queries** in the Blind Compass console (when **Query History** is enabled) to see the device's lookups arriving.
4. Keep your single-device fallback in mind: if the Blind Compass host is powered off without a second Node, household devices will not resolve new names until it returns or you roll back the router.

## 4. Rollback

If anything breaks for your household:

1. Open your router's admin page **by IP address**.
2. Return to **LAN / DHCP Server** DNS settings.
3. Restore the exact Primary/Secondary DNS (and IPv6 DNS) values you recorded—usually blank / router default.
4. Save and apply, then toggle Wi-Fi or reboot affected devices so they renew their DHCP lease.
