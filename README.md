# llmmesh

An ultra-lightweight, **zero-proxy Control Plane** for local multi-node LLM clusters written in **Go 1.22+**.

`llmmesh` discovers running inference backends (**llama.cpp**, **vLLM**, **oMLX**, **Ollama**, and OpenAI-compatible servers), tracks live health strictly in RAM, and exports host-aware client configs (**Oh My Pi `models.yml`** and **JSON SDK manifests**) so every client talks **directly** to the right worker node — over `127.0.0.1` (**0-hop loopback**) when running on the same host, or **1-hop LAN / Tailscale** when remote.

---

## Architecture: Zero-Proxy Data Plane

`llmmesh` **never proxies inference traffic**. It stays strictly off the hot token-streaming path.

```text
                       ┌───────────────────────────────────────────────┐
                       │         llmmesh Control Plane (Go)            │
                       │  • Static Topology: state.json (atomic)       │
                       │  • Live Probes:     RAM-only ProbeSnapshots   │
                       │  • REST API + Embedded Air-Gapped Dark UI     │
                       └───────────┬───────────────────────┬───────────┘
                     background    │                       │  sync (pull config)
                     health probes │                       │  ~/.omp/agent/models.yml
                     (RAM only)    │                       │  or llmmesh.json
                                   ▼                       ▼
  ┌────────────────────────────────────────────────────────────────────────────┐
  │                       ZERO-PROXY DATA PLANE (Direct)                       │
  │                                                                            │
  │  Client on mac-studio-01  ── 0-hop ──▶ http://127.0.0.1:8080/v1  (oMLX)    │
  │  Client on mac-studio-01  ── 1-hop ──▶ http://192.0.2.20:8000/v1 (vLLM)    │
  │  Client on gpu-worker-01  ── 0-hop ──▶ http://127.0.0.1:8000/v1  (vLLM)    │
  │  Client on laptop-01      ── 1-hop ──▶ http://100.64.0.30:8081/v1 (llama)  │
  └────────────────────────────────────────────────────────────────────────────┘
```

### Design Principles

- **Zero-Proxy Inference:** Zero added latency, zero memory buffering of streaming SSE tokens, zero single point of failure for active inference sessions.
- **Single Static Binary (`CGO_ENABLED=0`):** Cross-compiles cleanly for `darwin/arm64`, `linux/amd64`, and `linux/arm64` with **one** external dependency (`gopkg.in/yaml.v3`). Everything else uses the Go 1.22+ standard library.
- **100% Offline Embedded UI:** Single `//go:embed` dark-mode HTML dashboard with inline CSS and vanilla JS — zero CDN links, zero npm/Node build steps, works on air-gapped LANs.
- **Clean Storage Split (No SQLite):**
  - Static topology (`nodes`, `roles`) stored in `$LLMMESH_DATA_DIR/state.json` (default: `$XDG_DATA_HOME/llmmesh/state.json` or `~/.local/share/llmmesh/state.json`, strictly outside your git repo), protected by `sync.RWMutex` and written atomically (`CreateTemp` → `Write` → `Sync` → `Close` → `Rename`).
  - Live `ProbeSnapshot` telemetry stays **strictly in RAM** and is never written to disk (zero SSD wear, clean git/backup diffs).

---

## Quickstart (3 Commands: `init` → `join` → `connect`)

Build or download the single static `llmmesh` binary (`CGO_ENABLED=0`), then:

```bash
# 1. Bootstrap a Primary control plane (auto-detects Tailscale/LAN IP, writes 0600 credentials.env, scans local LLMs)
llmmesh init --install-service

# 2. On another machine, join as a read-only Follower or register a local Worker
#    (get the copy-ready command anytime with: llmmesh invite --env-safe)
LLMMESH_INVITE="llmmesh_inv1_..." llmmesh join --mode follower --install-service
LLMMESH_INVITE="llmmesh_inv1_..." llmmesh join --mode worker

# 3. Connect Oh My Pi, Pi, or OpenCode independently (non-destructive, zero-proxy direct endpoints) & verify cluster health
llmmesh connect omp
llmmesh connect pi --include-secrets
llmmesh connect opencode --include-secrets
llmmesh doctor
```

### Option B: 6-Digit One-Time Device Pairing (Zero Token Copy-Paste)

On the Primary Hub GUI, click **`+ Pair Device`** to display a 120-second one-time 6-digit PIN (`482-917`). On the joining machine:

- **Desktop GUI:** Open `Setup Wizard -> Join Existing Cluster`, enter the Primary Hub address and 6-digit code, choose `Client Only`, `Worker`, or `Follower`, and click **Approve** on the Primary Hub.
- **CLI:** `llmmesh pair http://<primary-tailscale-ip>:8480 482-917 --mode client` (or `worker` / `follower`).

**Transport Security Guard:**
- `share_worker_keys` (automatic sync of worker Bearer API keys) is permitted **only** over encrypted/trusted transports: **Tailscale** (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), **HTTPS/TLS** (direct TLS or loopback reverse proxy with `X-Forwarded-Proto: https`), or **loopback** (`127.0.0.1` / `::1`).
- Plaintext non-Tailscale LAN HTTP blocks worker key sharing with HTTP `403`.
- Plaintext **public** HTTP blocks credential transfer entirely with HTTP `403` and displays an explicit warning requiring Tailscale or HTTPS/TLS.

> Preview service files without writing to disk or calling `systemctl`/`launchctl` by adding `--dry-run`.

### Desktop Tray App (`llmmesh-desktop`, v0.5.0)

An optional native Menu Bar (macOS) / System Tray (Linux, pure-Go D-Bus StatusNotifierItem) app lives in the separate [`desktop/`](desktop/) module so the root CLI module keeps strictly one dependency (`gopkg.in/yaml.v3`). It runs the control plane in-process with loopback-only setup APIs, single-use `#bootstrap=<nonce>` auto-auth, a First-Run Onboarding Wizard (Primary Hub or Worker/Follower Join, including inline API key prompts for HTTP 401 local LLMs), a zero-terminal **Setup & Apps** connection hub (independent **OMP**, **Pi**, and **OpenCode** cards with live connection badges), **Doctor** diagnostics, **Launch at Login** (`--no-browser` quiet mode), and a built-in **offline Web Chat** tab.

#### Built-In Offline Web Chat UI (Loopback-Only)

- Aggregates all active cluster **Roles** and **Nodes** into a single streaming chat tab with multi-turn bubbles, XSS-safe offline Markdown/code blocks, collapsible `reasoning_content`, TTFT/elapsed badges, `Stop` cancellation, collapsible system prompt / temperature / max tokens, and image attachment (`image_url` data URIs for vision models).
- Backed by `POST /api/v1/setup/chat/completions`, strictly locked behind the 4-layer local desktop security boundary (`EnableLocalSetupAPI`, loopback `127.0.0.1`/`::1` only, anti-CSRF `Sec-Fetch-Site`/`Origin`, constant-time Bearer auth, `Cache-Control: no-store`). Worker Bearer API keys are resolved server-side and never exposed to browser JS.
- **External clients (`omp`, `pi`, `opencode`, Python SDK, `curl`) remain 100% zero-proxy direct** to worker nodes.

```bash
make build-desktop
./dist/llmmesh-desktop-linux-amd64
```

Packaging scripts are available at `desktop/packaging/build-macos-app.sh` and `desktop/packaging/build-linux-bundle.sh`.

---

## Manual Build & Setup

### Install

**Option A — `go install` (Go 1.22+):**

```bash
go install github.com/0ArchLinux0/llmmesh/cmd/llmmesh@v0.2.0
```

**Option B — Prebuilt static binaries (`CGO_ENABLED=0`):**

Download the binary for your platform from [GitHub Releases](https://github.com/0ArchLinux0/llmmesh/releases) (`llmmesh-darwin-arm64`, `llmmesh-darwin-amd64`, `llmmesh-linux-amd64`, `llmmesh-linux-arm64`) and verify against `SHA256SUMS`:

```bash
curl -fsSLO https://github.com/0ArchLinux0/llmmesh/releases/download/v0.2.0/llmmesh-linux-amd64
curl -fsSLO https://github.com/0ArchLinux0/llmmesh/releases/download/v0.2.0/SHA256SUMS
grep 'llmmesh-linux-amd64' SHA256SUMS | sha256sum -c -
chmod +x llmmesh-linux-amd64 && sudo mv llmmesh-linux-amd64 /usr/local/bin/llmmesh
```

### 1. Build from source

```bash
git clone https://github.com/0ArchLinux0/llmmesh.git
cd llmmesh
make build
./bin/llmmesh version
```

Or cross-compile static binaries for all cluster machines:

```bash
make build-all
# Outputs:
#   dist/llmmesh-darwin-arm64
#   dist/llmmesh-darwin-amd64
#   dist/llmmesh-linux-amd64
#   dist/llmmesh-linux-arm64
```

### 2. Import a cluster seed

Copy and customize [`examples/seed.example.yaml`](examples/seed.example.yaml) with your cluster nodes and roles, then import it into `state.json`:

```bash
./bin/llmmesh import-seed --file examples/seed.example.yaml
```

### 3. Probe your cluster

```bash
./bin/llmmesh probe
```

`llmmesh` concurrently probes all enabled nodes and auto-detects:
- **llama.cpp** (`/v1/models`, `/props`, `/slots`, `/health` — extracts context window & busy slots)
- **vLLM** (`/v1/models`, `/version`, `/health` — extracts `max_model_len` & version)
- **oMLX** (`/v1/models`, `/v1/status`, `/health` — extracts Apple Silicon memory usage & version)
- **Ollama** (`/api/version`, `/api/tags`, `/api/ps` — highlights loaded VRAM models first)
- **Generic OpenAI-compatible** fallback

### 4. Start the Control Plane server & dashboard

```bash
export LLMMESH_API_TOKEN="$(openssl rand -hex 32)"
./bin/llmmesh serve --listen 0.0.0.0:8480
```

Open `http://<control-plane-ip>:8480/` in any browser on your LAN — works completely offline.

### 5. Sync host-aware client configs on every machine

#### Oh My Pi (`~/.omp/agent/models.yml`)

```bash
# Run on any machine in the cluster (automatically resolves 0-hop loopback for local nodes)
./bin/llmmesh sync --target omp --server http://192.0.2.10:8480
```

The OMP exporter uses `gopkg.in/yaml.v3` AST nodes to merge **non-destructively**:
- Preserves all existing comments, custom top-level keys, and unmanaged providers verbatim.
- Marks managed providers with `# managed-by: llmmesh`.
- Updates managed entries in-place and prunes removed `llmmesh` roles cleanly.
- Writes `~/.omp/agent/models.yml` atomically.

Preview without writing using `--dry-run`:

```bash
./bin/llmmesh sync --target omp --server http://192.0.2.10:8480 --hostname mac-studio-01 --dry-run
```

#### Python / Agent Pipelines (JSON SDK Manifest)

```bash
./bin/llmmesh sync --target json --server http://192.0.2.10:8480 --output llmmesh.json
```

Consume directly from Python with zero proxy overhead:

```python
import json, os
from openai import OpenAI

manifest = json.load(open("llmmesh.json"))
coder = manifest["roles"]["primary-coder"]

client = OpenAI(
    base_url=coder["base_url"],  # http://127.0.0.1:8080/v1 locally or 1-hop LAN IP remotely
    api_key=os.environ.get(coder.get("api_key_env", ""), "not-needed"),
)
resp = client.chat.completions.create(
    model=coder["model"],
    messages=[{"role": "user", "content": "Write a lock-free ring buffer in Go."}],
)
```

---

### Host-Aware Loopback Controls (`disable_loopback` & `loopback_host`)

By default, when the caller's hostname matches a node's `hostname` or `host_aliases`, both the prober and exporters rewrite requests to `127.0.0.1:<port>` for 0-hop loopback routing. Two optional per-node fields handle specialized bind topologies:

- **`disable_loopback: true`** — Never rewrite to `127.0.0.1`; always use the node's direct LAN/Tailscale address even on the local host (essential for workers bound exclusively to a Tailscale interface such as `--host 100.64.0.30` where `127.0.0.1` returns `connection refused`).
- **`loopback_host: "<ip>"`** — Override the default `127.0.0.1` loopback target when `disable_loopback` is `false` (for example `127.0.0.2` or `::1`).

---

### Level 2 HA: Primary + Read-Only Follower

Run a second `llmmesh` instance on another host in read-only Follower mode so clients, OMP, and pipelines seamlessly fail over if the Primary goes down:

```bash
# Primary (writes enabled, exports GET /api/v1/state with ETag + Bearer auth)
export LLMMESH_API_TOKEN="$(openssl rand -hex 32)"
./bin/llmmesh serve --listen 0.0.0.0:8480

# Follower on another machine (--follow automatically enforces --read-only)
export LLMMESH_API_TOKEN="<same-or-local-token>"
export LLMMESH_FOLLOW_TOKEN="<primary-api-token>"
./bin/llmmesh serve --listen 0.0.0.0:8480 --follow http://192.0.2.10:8480 --follow-interval 30s
```

- **Zero split-brain:** `--follow` forces `--read-only=true`, returning HTTP `405 Method Not Allowed` on all node/role/import mutations while keeping reads, exports, and `POST /api/v1/probe` active.
- **ETag / 304 mirroring:** Follower pulls `GET /api/v1/state` with `If-None-Match` and writes local `state.json` atomically only when canonical topology changes.
- **Independent probing & singleflight coalescing:** Each Follower probes worker nodes directly; concurrent `POST /api/v1/probe` requests coalesce onto a single in-flight probe burst.
- **CLI multi-server failover:** Pass comma-separated servers to `sync` and `probe`:
  ```bash
  ./bin/llmmesh sync --target omp --server http://192.0.2.10:8480,http://192.0.2.20:8480
  ./bin/llmmesh probe --server http://192.0.2.10:8480,http://192.0.2.20:8480
  ```

### Native OMP Extension (Zero-Daemon Live Registration)

Instead of running a background sync daemon, install [`integrations/omp-extension/`](integrations/omp-extension/README.md) into `~/.omp/agent/extensions/llmmesh/index.ts`. It registers live providers via `api.registerProvider()` with 3-tier failover (`Primary -> Follower -> local cache`), exposes `/mesh-sync` (and `/mesh-sync probe`), and reloads cleanly on `/reload`.

---

## CLI Reference

| Command | Description | Key Flags |
|---|---|---|
| `llmmesh init` | Bootstrap Primary: detect IP, generate `0600` `credentials.env`, scan local LLM ports, optional user-level service | `--bind`, `--port`, `--data-dir`, `--config-dir`, `--scan`, `--extra-ports`, `--token`, `--install-service`, `--system`, `--dry-run`, `--force` |
| `llmmesh invite` | Print compact `llmmesh_inv1_...` invite token and copy-ready Follower/Worker join commands | `--config-dir`, `--primary`, `--token`, `--env-safe` |
| `llmmesh join [invite]` | Onboard as read-only Follower or register a local Worker node on Primary | `--mode (follower\|worker)`, `--invite-file`, `--primary`, `--token`, `--bind`, `--port`, `--worker-port`, `--node-id`, `--role`, `--backend`, `--api-key-env`, `--worker-api-key`, `--install-service`, `--dry-run` |
| `llmmesh pair <primary_url> <pin>` | Pair using a 6-digit one-time PIN with GUI Approve/Deny on Primary | `--mode (client\|worker\|follower)`, `--device-name`, `--worker-port`, `--node-id`, `--role`, `--bind`, `--port`, `--install-service` |
| `llmmesh connect <target>` | Install OMP/Pi/OpenCode integrations independently or emit `env`/`python`/`curl` zero-proxy snippets | `omp\|pi\|opencode\|env\|python\|curl`, `--server`, `--token`, `--config-dir`, `--transport`, `--shell`, `--omp-dir`, `--pi-dir`, `--opencode-config`, `--include-secrets`, `--dry-run` |
| `llmmesh doctor` | Verify `0600` credentials, server reachability/auth, node contexts, and independent OMP/Pi/OpenCode health | `--server`, `--token`, `--config-dir`, `--omp-dir`, `--pi-dir`, `--opencode-config` |
| `llmmesh serve` | Run REST API, embedded UI, background prober, and optional Follower mirror | `--listen`, `--data-dir`, `--probe-interval`, `--probe-timeout`, `--api-token`, `--require-auth-read`, `--allow-secret-export`, `--enable-mode-control`, `--read-only`, `--follow`, `--follow-interval`, `--follow-token`, `--hostname` / `--host` |
| `llmmesh sync` | Generate/merge host-aware OMP YAML or JSON SDK manifest (multi-server failover) | `--target (omp\|json)`, `--output`, `--server url1,url2`, `--token`, `--hostname` / `--host`, `--transport (auto\|lan\|tailscale)`, `--dry-run` |
| `llmmesh import-seed` | Atomically import nodes & roles from YAML/JSON seed | `--file`, `--data-dir`, `--replace`, `--server`, `--token` |
| `llmmesh probe` | One-shot concurrent probe of all nodes or a single node (multi-server failover) | `--node`, `--timeout`, `--hostname` / `--host`, `--transport`, `--json`, `--server url1,url2` |
| `llmmesh version` | Print version, commit, build date, Go version, platform | — |

---

## REST API Overview

| Method & Path | Description | Auth (when token set) |
|---|---|---|
| `GET /` | Embedded single-file dark-mode UI | Public |
| `GET /healthz` | Liveness check | Public |
| `GET /api/v1/status` | Cluster counts, uptime, feature flags, Follower sync status | Public (or Bearer with `--require-auth-read`) |
| `GET /api/v1/state` | Canonical `StateFile` export with strong SHA-256 `ETag` (`304 Not Modified`) | **Bearer Required** (whenever token set) |
| `GET /api/v1/nodes` | List nodes + RAM snapshots + resolved endpoints (`?hostname=&transport=`) | Public (or Bearer) |
| `POST /api/v1/nodes` | Create node | **Bearer Required** |
| `PUT /api/v1/nodes/{id}` | Update node | **Bearer Required** |
| `DELETE /api/v1/nodes/{id}` | Delete node (`409 Conflict` if referenced by a role) | **Bearer Required** |
| `POST /api/v1/nodes/{id}/probe` | Trigger immediate probe for one node | **Bearer Required** |
| `POST /api/v1/nodes/{id}/resources` | On-demand read-only GPU VRAM, RAM, and Swap check (never polled) | **Bearer Required** |
| `GET /api/v1/nodes/{id}/runtime` | Read runtime tuning status and live context/slot counts | Public (or Bearer) |
| `POST /api/v1/nodes/{id}/runtime` | Opt-in allowlisted context/slot tuning + worker restart (supports `dry_run`) | **Bearer Required + Opt-In Locks** |
| `POST /api/v1/nodes/{id}/mode` | Trigger opt-in allowlisted SSH `systemctl` mode switch | **Bearer Required + Opt-In Locks** |
| `GET /api/v1/roles` | List roles with resolved direct endpoints & health | Public (or Bearer) |
| `POST/PUT/DELETE /api/v1/roles[/{id}]` | Manage roles (enforces node referential integrity) | **Bearer Required** |
| `POST /api/v1/probe` | Trigger immediate full-cluster probe | **Bearer Required** |
| `GET /api/v1/export/omp` | Host-aware Oh My Pi YAML preview | Public (or Bearer) |
| `GET /api/v1/export/json` | Host-aware JSON SDK manifest | Public (or Bearer) |
| `POST /api/v1/import-seed` | Bulk import YAML/JSON seed (`?replace=true\|false`) | **Bearer Required** |

---

### On-Demand GPU VRAM, RAM & Swap Telemetry (`v0.6.0`)

Each node card includes a click-only **Memory** button backed by `POST /api/v1/nodes/{id}/resources`. It is **never** polled by the background prober and never written to `state.json`:

- **Linux:** Queries `nvidia-smi` (single or multi-GPU VRAM used/free/total) and `/proc/meminfo` (RAM + Swap). If `nvidia-smi` reports an error (e.g., NVML driver/library mismatch), RAM and Swap are still returned along with GPU model names from `/proc/driver/nvidia/gpus/*/information` and a warning message.
- **macOS (Apple Silicon):** Queries `sysctl hw.memsize`, `sysctl vm.swapusage`, and `vm_stat`, paired with the live oMLX unified memory pool snapshot when available.
- **Remote nodes:** Executed over a fixed, zero-interpolation read-only POSIX SSH script when `resource_probe`, `runtime_control`, or `mode_control` SSH settings are configured; otherwise falls back to backend probe memory telemetry with an explanatory warning.

### Opt-In Context & Slots Runtime Tuning (`v0.6.0`)

Nodes with `runtime_control.enabled: true` expose a **Ctx / Slots** button in the Web UI (requires `LLMMESH_ENABLE_MODE_CONTROL=true` / `--enable-mode-control` on the server):

- **`llamacpp_systemd`:** Writes validated integer values to `env_file` (default `LLAMA_CTX_SIZE` and `LLAMA_PARALLEL`), then runs allowlisted `systemctl restart -- <unit>`. The UI displays live `Total KV (-c) = per-slot × slots` calculations and quick presets.
- **`omlx_launchd`:** Non-destructively updates `scheduler.max_concurrent_requests` in `settings.json` and `models[<key>].max_context_window` in `model_settings.json` (preserving permissions and creating a one-time `.bak.pre-llmmesh` backup), then runs `launchctl kickstart -k gui/<uid>/<unit>`.
- Both drivers support `dry_run: true` to preview exact file updates and commands before restarting.

---

## Security Model

1. **Constant-Time Bearer Authentication:** When `LLMMESH_API_TOKEN` (or `--api-token`) is set, all mutating endpoints (`POST`, `PUT`, `DELETE`) require `Authorization: Bearer <token>` validated with `crypto/subtle.ConstantTimeCompare`. Set `LLMMESH_AUTH_READ=true` (or `--require-auth-read`) to protect read APIs as well.
2. **Secure-by-Default Binding:** `llmmesh serve` binds to `127.0.0.1:8480` by default and logs an explicit warning if exposed on a non-loopback address without an API token.
3. **No Plaintext LLM Secrets in `state.json` (Opt-In Export Guard):** Nodes configured with `auth_mode: bearer` store only an environment variable name (`api_key_env`), never raw API keys. `state.json` is written with `0600` permissions inside a `0700` data directory. Default `/api/v1/export/json` never emits worker secrets; resolved `api_key` values are included **only** when `--allow-secret-export` (`LLMMESH_ALLOW_SECRET_EXPORT=true`) is enabled **and** `LLMMESH_API_TOKEN` is set **and** valid Bearer auth is provided with `?include_secrets=1` (returning `403` when disabled or `401` when unauthorized).
4. **Opt-In Allowlisted SSH Mode Control:**
   - **Double-locked off by default:** Requires BOTH server-level `LLMMESH_ENABLE_MODE_CONTROL=true` AND per-node `mode_control.enabled: true`.
   - **Zero shell interpolation:** Commands are executed directly via `os/exec.CommandContext("ssh", ...)` with `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), `--` option termination, and `systemctl stop/start -- <units>`.
   - **Strict allowlist:** Every unit must match `^[a-zA-Z0-9][a-zA-Z0-9@_.-]{0,127}\.service$` AND appear explicitly in `mode_control.allowed_units`.
   - Configure remote sudoers narrowly so the SSH user can only stop/start the specific LLM `.service` units:
     ```sudoers
     llmops ALL=(root) NOPASSWD: /bin/systemctl start -- vllm-reasoning.service, /bin/systemctl stop -- vllm-reasoning.service, /bin/systemctl start -- vllm-vision.service, /bin/systemctl stop -- vllm-vision.service
     ```
5. **Air-Gapped Browser Hardening:** The embedded UI serves strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, escapes all dynamic values before rendering, and stores user-entered Bearer tokens solely in tab-scoped `sessionStorage`.

---

## Service Deployment

- **Linux (`systemd`):** See [`examples/systemd/llmmesh.service`](examples/systemd/llmmesh.service) (Primary) and [`examples/systemd/llmmesh-follower.service`](examples/systemd/llmmesh-follower.service) (Read-Only Follower)
- **macOS (`launchd`):** See [`examples/launchd/com.llmmesh.plist`](examples/launchd/com.llmmesh.plist)

---

## License

MIT License — see [LICENSE](LICENSE).
