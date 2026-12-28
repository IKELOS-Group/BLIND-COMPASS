# Reach the console directly on the home network

Home users need to set up a headless machine from a browser on another device. The Linux Compose installation will serve the console directly at the selected LAN IP address and port from the first visit onward, without an SSH tunnel, a reverse proxy or a working DNS service.

## Network boundaries

Use Linux host networking by default to preserve client addresses for filtering and avoid translating DNS ports. This shares the host network namespace, so run as a non-root user, grant only the capabilities needed to bind the selected ports and bind only to explicit addresses. Document bridge networking separately.

Keep console access separate from DNS permissions. Suggest a home network and client range, then require confirmation before accepting DNS queries from the LAN. Never change router settings automatically.

## Establishing trust

Generate and persist a separate HTTPS certificate for each installation, covering the selected LAN IP. This works before the VPN or a domain name is available. Browsers will warn about the self-signed certificate, so the installer must display its SHA-256 fingerprint locally and the guide must show how to compare it with the browser’s certificate before entering credentials. Stop if they differ. Allow replacement with a trusted certificate later.

Require a one-time setup token so that another device on the LAN cannot claim a fresh installation simply by visiting first. The installer may display it in the operator’s terminal. Keep it out of service logs, URLs and reports. Invalidate it once the first administrator is created.
