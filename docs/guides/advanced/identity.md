# Identity (OIDC Realms and SCIM)

Optional advanced feature under **System -> Authentication -> Realms**. Most households only need a local administrator account.

A **Realm** is an external identity service you run and trust (such as an OpenID Connect provider) to sign administrators into a Blind Compass **Node** or **Pair** and restrict access by group membership.

## Key Realm settings (`auth.realms[]`)

| Field | Description |
| --- | --- |
| `id` | Lowercase identifier (`^[a-z0-9][a-z0-9-]{0,31}$`) |
| `name` | Display name |
| `enabled` | Enable or disable this Realm |
| `issuer` | OIDC issuer URL |
| `address` | Optional direct address override |
| `ca_pem` | Optional CA certificate PEM |
| `client_id` / `client_secret` | OIDC client credentials (`client_secret` is encrypted, write-only) |
| `scopes` | Requested OIDC scopes |
| `username_claim` / `groups_claim` | Claims mapped to username and groups |
| `allowed_groups` | Only users in these groups may sign in |
| `scim_enabled` / `scim_token` | Enable SCIM v2 directory provisioning (`/api/v1/scim/v2/{realm}/...`) |

## Lockout protections

Blind Compass enforces safety checks before allowing authentication changes:

- At least **one** sign-in method (local user or enabled OIDC Realm) must remain available.
- Disabling local sign-in (`auth.local_disabled: true`) requires:
  - an active session in an enabled OIDC Realm,
  - if SCIM is enabled on that Realm, at least one provisioned user in an allowed group, and
  - in a **Pair**, a reachable Peer with OIDC support.

## Rollback

Keep a local administrator account enabled until you have tested signing in and out through your Realm. To stop using an external Realm, disable it in **System -> Authentication -> Realms** while signed in as an admin.
