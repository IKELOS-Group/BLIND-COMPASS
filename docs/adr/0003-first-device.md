# Guide one device through setup before changing the home network

Docker Compose and a guided setup wizard are the primary installation path. Requiring a working VPN adds a setup step, but a silent fallback would disclose lookups outside the intended route. The wizard must verify an upstream lookup through the VPN and help the user test one device before suggesting router changes.

## Acceptance target

A user with basic Linux and Docker experience, a supported host and compatible VPN credentials should get one device resolving names through Blind Compass within 15 minutes. The quickstart must also explain how to restore the device’s previous DNS settings. This is a design target pending a timed installation test.
