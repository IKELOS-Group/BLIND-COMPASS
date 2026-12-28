# Set up your first device

Start with one laptop or phone. Leave the router alone until you have tested DNS and know how to undo the change.

## 1. Choose the machine that will stay on

Check the [requirements](requirements.md) first. Use a Linux computer or 64-bit Raspberry Pi with Docker Engine and Compose 2.20 or later. Arrange a stable address for it on your home network, for example by reserving an address in your router. This guide uses **192.168.1.50**. Substitute your machine’s address throughout.

Have a [Mullvad device key and tunnel addresses](../vpn/mullvad.md) or a [WireGuard configuration](../vpn/wireguard.md) ready. A WireGuard endpoint must be an IP address. You can open the console without the VPN, but you need a working tunnel to resolve new external names.

## 2. Start the appliance

Open a terminal on your Linux host. If you have the alpha source archive, start in the folder where you saved it and unpack it once into a new directory. Skip this step if you already have a checkout.

If you received a matching `.sha256` file, check the archive before installation with `sha256sum -c blind-compass-0.1.0-alpha.1-source.tar.gz.sha256` in the download folder. Stop if the check fails.

```sh
tar -xzf blind-compass-0.1.0-alpha.1-source.tar.gz
cd BLIND-COMPASS
```

From the folder containing `compose.yaml`, run the installer.

```sh
./install.sh --build
```

It checks your host, builds the image and starts the container. The first build downloads dependencies and may take several minutes. You do not need Go or Node.js on the host. Look for **Blind Compass console** and **Certificate SHA-256 fingerprint** in your terminal.

The installer selects a private LAN address automatically when there is only one suitable address. If you have several Ethernet or Wi-Fi connections, [choose your LAN address](../install/docker-compose.md#choose-your-lan-address) and run the installer again.

If the port check fails, see [port conflicts](../help/troubleshooting.md). Leave other DNS services running until you know which address each one uses. The [manual Compose guide](../install/docker-compose.md) covers startup without the script.

## 3. Sign in from your browser

Open the printed address, for example **https://192.168.1.50:8053**, from the same home network. The browser will warn about the local certificate. Follow [certificate verification](first-run-and-trust.md) to compare the browser’s SHA-256 fingerprint with the one in the terminal. **Stop if they differ.**

Enter the one-time token and choose an administrator name and a unique password of at least 10 characters. If you need the token again before creating the account, run this in the project directory on the Docker host.

```sh
docker compose exec blind-compass blind-compassctl setup-token
```

Keep the token out of chat, screenshots and support reports. Choose **Create administrator**. If you are replacing a machine, use [Restore from a portable encrypted backup](../operations/backups-and-recovery.md) instead.

![First-run setup with the certificate reminder, token command and administrator form](../../../assets/screenshots/first-run.png)

## 4. Connect and verify the VPN

On **Welcome & preflight**, a missing VPN warning is expected on a new installation. Select **Set up the VPN**, then choose **Mullvad** or **Other WireGuard**. Enter the details you prepared and save them. Once the tunnel connects, choose **Verify fresh lookup through VPN**.

![VPN step before entering a provider key](../../../assets/screenshots/vpn-step.png)

Wait for the lookup to succeed. A running container alone cannot tell you whether private resolution works. If the test fails, [check the VPN](../vpn/diagnostics.md) before changing any device.

## 5. Choose who can use DNS

Confirm the server’s home address and the allowed network. For example, `192.168.1.0/24` covers devices on a typical `192.168.1.x` network. Check that it actually matches your router’s network. Enable DNS on port 53 for TCP and UDP. Leave public interfaces and port forwarding off.

Start with **Balanced** filtering and **Standard** query history, or choose **Maximum privacy** to skip individual query history. Check the confirmation box and choose **Confirm & enable LAN DNS**. Check that the lists finish downloading. You can [adjust blocking](../dns/filtering.md) later.

## 6. Test one device

On a second computer, try a direct query before changing your settings. On Linux or macOS with `dig` installed, run the following.

```sh
dig @192.168.1.50 example.com
```

On Windows, use PowerShell.

```powershell
Resolve-DnsName example.com -Server 192.168.1.50
```

Look for an address in the answer. A timeout or `SERVFAIL` means you should [troubleshoot](../help/troubleshooting.md) before proceeding.

Write down your device’s original DNS settings. Follow the [device guide](../devices/index.md) to set its DNS server to the IP address alone, without `https://` or `:8053`. Open a new website. In **Test one device**, check that the test IP belongs to that device and select **Confirm lookup reached Blind Compass**. When query history is enabled, check **Queries** for a request from your device. This second check matters because a direct test only proves the server answered when explicitly asked.

## Undo the change

Restore the previous DNS settings on that device, usually **Automatic** or **DHCP**, and reconnect to Wi-Fi. Once all devices have returned to their previous DNS, you can stop the appliance with `docker compose stop`. Keep the volume so you can resume with `docker compose start`.

Only after a successful device test should you consider [configuring the router](../devices/routers.md).
