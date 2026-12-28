# Connect an iPhone or iPad

These steps apply only to your home Wi-Fi network (cellular data is unaffected). Replace `192.168.1.50` with your Node's `BLIND_COMPASS_LAN_IP`.

## 1. Record your previous DNS settings

1. Open **Settings** -> **Wi-Fi**.
2. Tap the **`i`** icon next to your home Wi-Fi network.
3. Scroll to **Configure DNS** and tap it.
4. Note whether it is set to **Automatic** or **Manual**. If Manual, write down the existing DNS server addresses.

## 2. Set Blind Compass as DNS

1. Tap **Manual**.
2. Tap the red minus icon next to any existing DNS entries and delete them for the test (so iOS does not fall back to another resolver).
3. Tap **Add Server** and enter your Node's LAN IPv4 address (for example `192.168.1.50`).
4. Tap **Save**.

## 3. Verify

1. Toggle Wi-Fi off and back on, or wait a few seconds, then open a website in Safari.
2. Check the Blind Compass console (**Queries** page, when **Query History** is enabled) to verify lookups appear from your iPhone or iPad's IP address.

*(Note: If **iCloud Private Relay** or **Limit IP Address Tracking** is turned on, Safari may route some lookups through Apple's relays instead of your LAN DNS.)*

## 4. Rollback

1. Return to **Settings** -> **Wi-Fi** -> **`i`** next to your network -> **Configure DNS**.
2. Select **Automatic** (or restore the Manual entries you recorded).
3. Tap **Save**.
