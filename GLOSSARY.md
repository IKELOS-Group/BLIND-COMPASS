# IKELOS Blind Compass

Blind Compass is a DNS appliance for home networks. It answers local names and sends upstream lookups through a VPN and a relay.

## Language

### Home use

**Personal Use**:
An individual's noncommercial use of Blind Compass for their own household or personal homelab. Running DNS for a business, school, nonprofit or paying customer falls outside this scope.

**Node**:
One Blind Compass appliance that can answer DNS lookups on its own.
_Avoid_: Server, box, instance

**Console**:
The administration interface for a **Node** or **Pair**. The console address is where you manage Blind Compass, while the DNS address is what you give your devices for lookups.

**Setup Token**:
A one-time code that lets the person installing a **Node** create its first administrator account.
_Avoid_: Default password, license key

**Pair**:
Two **Nodes** that one operator runs as a single DNS service.
_Avoid_: Cluster, HA group

**View**:
A named group of DNS clients that share rules for local names and filtering, selected by where each request arrives and the client’s address.

### How a lookup travels

**Server**:
A VPN endpoint that a **Node** can connect to.
_Avoid_: Relay

**Tunnel**:
A live VPN connection to one **Server**.

**Exit**:
The **Server** a lookup leaves through.

**Relay**:
The middle hop that forwards an encrypted lookup to a **Resolver** without reading the name.

**Resolver**:
The last hop that reads the name and returns an answer. It sees the **Relay** as the sender.

**Route**:
One **Relay** and **Resolver** combination used through a particular **Tunnel**. In the default 3-hop mode, the VPN **Exit**, **Relay**, and **Resolver** must each have a distinct operator, ASN, and network prefix (`/24` for IPv4, `/48` for IPv6).

**Backup Route**:
A slower **Route** that passes every admission check except the primary latency limit (`upstream.max_rtt_ms`, default `90` ms) while staying within `upstream.backup_max_rtt_ms` (default `600` ms). It carries no normal traffic; it is used to retry failed or bogus lookups over different operators, and as a last resort if every primary route fails.

**Trust Anchor**:
A DNSSEC `DS` record that starts the chain of trust used for local validation. By default Blind Compass uses the compiled-in IANA root anchors.

**Negative Trust Anchor**:
A domain below which Blind Compass skips DNSSEC validation so you can reach a site whose own DNSSEC signatures are broken. Use it sparingly and temporarily.

### Filtering and recovery

**Protection**:
A safeguard against a specific class of threat that a household can turn on or off.

**Blocklist**:
A collection of names or patterns used to block matching lookups.

**Protection Profile**:
A selection of **Protections** and **Blocklists** for a household. Balanced is the recommended starting point.

**Query History**:
The record of individual DNS lookups retained by a **Node** for review.

**Support Report**:
A summary of diagnostic results that an administrator can review and share when asking for help.

**Backup**:
A protected copy of a **Node**’s settings, credentials and local data that can restore service on a replacement machine.
_Avoid_: Configuration export
