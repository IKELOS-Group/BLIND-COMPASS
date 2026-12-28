# Lookup Archive and Assistant

Both features are **optional**, **disabled by default**, and not required for household DNS.

## Lookup Archive (`System -> Lookup Archive`)

The **Lookup Archive** is an external store outside your Nodes that holds lookup history for searching, top-N reports, new domains, and time-series charts (**Search** page in the console).

Configuration fields (`archive`):

| Field | Description |
| --- | --- |
| `enabled` | `false` by default |
| `url` | `http://ip:port` or `https://ip:port` (must be an IP literal and port — no path, query, or userinfo) |
| `ca_pem` | Optional CA certificate PEM for HTTPS |
| `database` | SQL identifier (`[A-Za-z_][A-Za-z0-9_]{0,63}`) |
| `table` | SQL identifier |
| `write_user` / `write_password` | Write credentials (encrypted, write-only) |
| `read_user` / `read_password` | Separate read credentials (encrypted, write-only) |
| `retention_days` | Retention period in days |

*(Keeping write and read credentials separate limits what queries from the Search page can do.)*

## Assistant (`System -> Assistant`)

The **Assistant** connects to a **self-hosted language model** you run yourself to answer plain-language questions about your **Lookup Archive** using read-only searches. It cannot modify DNS settings, blocking rules, or VPN profiles.

Configuration fields (`assistant`):

| Field | Description |
| --- | --- |
| `enabled` | `false` by default |
| `url` | Base URL (`https://...`; `http://` is permitted only for loopback / `localhost`) |
| `address` | Optional `ip` or `ip:port` override for dialing the model server directly |
| `ca_pem` | Optional CA certificate PEM |
| `model` | Model identifier on your self-hosted endpoint |
| `api_key` | Optional API key (encrypted, write-only) |
| `max_answer_tokens` | Output token cap |

## Verification and rollback

- Use the status and test buttons under **System -> Lookup Archive** and **System -> Assistant** (`GET /api/v1/archive/status`, `GET /api/v1/assistant/status`, `POST /api/v1/assistant/test`).
- To disable either feature, set `enabled: false` and save. Existing DNS resolution is unaffected.
