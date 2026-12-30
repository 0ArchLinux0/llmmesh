# llmmesh Native Extension for Oh My Pi (`omp`)

Zero-daemon runtime provider integration for Oh My Pi (`omp v19.8+`).

Instead of running a background watcher writing `~/.omp/agent/models.yml`, this extension fetches host-aware zero-proxy routes from `llmmesh` (`GET /api/v1/export/json`) and registers providers directly in OMP's live `ModelRegistry` via `pi.registerProvider()` / `pi.unregisterProvider()`.

## Features

- **3-Tier Failover:** `Primary -> Follower -> Local Cache` (`~/.cache/llmmesh/registry_cache.json`).
- **Non-Blocking Startup:** Strictly bounded `AbortSignal.timeout` (default `1200ms` per server); fails softly if offline and no cache exists.
- **Zero-Proxy Endpoints:** Uses caller hostname (`--host` / `LLMMESH_HOST`) so local models resolve directly (0-hop or `disable_loopback` Tailscale direct) and remote models resolve 1-hop directly.
- **Live Slash Command (`/mesh-sync`):**
  - `/mesh-sync` — Re-syncs providers immediately from Primary → Follower → Cache and prunes removed `llmmesh-*` providers.
  - `/mesh-sync probe` — Triggers `POST /api/v1/probe` on the first reachable server (coalesced via singleflight) before refreshing providers.
- **`/reload` Compatible:** Re-runs cleanly on OMP's `/reload` without duplicating providers.
- **Duplicate Guard:** Warns if `~/.omp/agent/models.yml` still contains static `llmmesh-*` providers.

## Installation

1. Symlink or copy `index.ts` into your OMP agent extensions directory:

```bash
mkdir -p ~/.omp/agent/extensions/llmmesh
ln -sf /path/to/llmmesh/integrations/omp-extension/index.ts ~/.omp/agent/extensions/llmmesh/index.ts
```

*(If your shell sets `PI_CODING_AGENT_DIR`, place the symlink under `$PI_CODING_AGENT_DIR/extensions/llmmesh/index.ts` as well.)*

2. Create `~/.config/llmmesh/omp-extension.json` (permissions `0600`):

```json
{
  "servers": [
    "http://192.0.2.10:8480",
    "http://192.0.2.20:8480"
  ],
  "transport": "tailscale",
  "api_token": "",
  "cache_path": "~/.cache/llmmesh/registry_cache.json",
  "timeout_ms": 1200
}
```

## Environment Variable Overrides

| Variable | Description | Default |
|---|---|---|
| `LLMMESH_OMP_CONFIG` | Path to JSON config file | `~/.config/llmmesh/omp-extension.json` |
| `LLMMESH_SERVERS` | Comma-separated server URLs (`primary,follower`) | From config file |
| `LLMMESH_HOST` | Caller hostname passed to `?host=` | Short OS hostname |
| `LLMMESH_TRANSPORT` | Transport (`tailscale`, `lan`, `auto`) | `tailscale` |
| `LLMMESH_API_TOKEN` | Optional Bearer token for auth-protected endpoints | From config file |
| `LLMMESH_CACHE_PATH` | Local JSON manifest fallback cache path | `~/.cache/llmmesh/registry_cache.json` |
| `LLMMESH_TIMEOUT_MS` | Per-server HTTP timeout in milliseconds | `1200` |

## Verification

```bash
# List dynamically registered llmmesh providers
omp models find llmmesh --json

# Inside an interactive OMP session:
/mesh-sync
/mesh-sync probe
```
