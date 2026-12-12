<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="frontend/public/str8-logo-light.png" />
  <source media="(prefers-color-scheme: light)" srcset="frontend/public/str8-logo-dark.png" />
  <img src="frontend/public/str8-logo-dark.png" alt="str8-flow - Native Rust SOAR Workflow Engine" width="320" />
</picture>

# str8-flow

**Native Rust Visual SOAR Workflow Orchestrator for [str8](https://github.com/str8sec/str8) (`Axum` + `Tokio` + `SQLite WAL` + `React Flow`), n8n Webhook Compatibility, and WASM Plugin Sandbox**

[![Status](https://img.shields.io/badge/status-active-success)](#)
[![Platform](https://img.shields.io/badge/str8-SOAR_Orchestrator-006BB4)](https://github.com/str8sec/str8)
[![CI](https://github.com/str8sec/str8-flow/actions/workflows/ci.yml/badge.svg)](https://github.com/str8sec/str8-flow/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.91%2B-000000?logo=rust&logoColor=white)](Cargo.toml)
[![Nodes](https://img.shields.io/badge/built--in_nodes-45_(6_Native_SOAR)-017D73)](#native-soar-nodes)
[![Frontend](https://img.shields.io/badge/React_19-React_Flow-006BB4?logo=react&logoColor=white)](frontend/)
[![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED?logo=docker&logoColor=white)](Dockerfile)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2F%20MIT-017D73)](LICENSE)
[![Upstream](https://img.shields.io/badge/forked_from-z8run-343741)](https://github.com/z8run/z8run)

Sub-millisecond topological DAG execution, 6 native SOAR security nodes, multi-source threat intelligence consensus, AI triage, and interactive Telegram Human-in-the-Loop governance in `5.49 MiB` idle RAM.

</div>

str8-flow is the native Rust SOAR workflow orchestration engine for the **[str8 (Security Threat Response)](https://github.com/str8sec/str8)** platform (hardened fork of [z8run](https://github.com/z8run/z8run)).

It replaces heavy Node.js workflow runners (`~370 MB` RSS in `n8n`) with a compiled Rust/Tokio backend and embedded React Flow visual editor, while preserving drop-in webhook compatibility for existing str8 detection, phishing, proactive threat-hunting, and HITL callback playbooks.

---

## str8-flow capabilities

A concise summary of the execution, security, and SOAR orchestration capabilities built into str8-flow.

**Native Rust DAG execution & strict multi-port routing**

Workflows compile into topological execution plans powered by `Tokio` and `Axum 0.8`. Branching nodes (`soar-alert-extract`, `soar-intel-cache`, `soar-confidence-matrix`, `if-else`, `switch`) route payloads strictly by named port without leaking suppressed or dead-branch messages along fallback edges.

**6 native SOAR security nodes**

Purpose-built Rust executors eliminate fragile JavaScript Code nodes in security playbooks: alert extraction and noise deduplication, multi-source TI enrichment with cache ops, weighted confidence scoring, dynamic multi-provider LLM triage, HTML Telegram HITL keyboards, and `fleet-monitor` Active Response dispatch.

**n8n-compatible webhook ingestion & secret auth**

Maintains `POST /webhook/{slug}` routes alongside `/hook/{flow_id}/{*path}` so existing `fleet-monitor`, endpoint agents, and `tg-callback-poller.py` cut over cleanly without rewriting upstream integrations. Supports optional constant-time header validation (`X-SOAR-Webhook-Secret`) against `SOAR_WEBHOOK_SECRET`.

**Multi-source threat intelligence & differential cache**

`soar-intel-cache` evaluates hashes and phishing URLs natively against VirusTotal, MalwareBazaar, AlienVault OTX, local `misp-index`, Google Safe Browsing, and URLScan.io, enforcing differential TTL caching in SQLite (`7d` malicious, `24h` clean, `6h` unknown) and `fleet-monitor` verdict synchronization.

**Dynamic AI triage & HTML Telegram HITL**

`soar-ai-triage` reads active primary/fallback LLM providers and thresholds dynamically from `fleet-monitor` runtime configuration (`Google Gemini`, `OpenAI GPT`, `Anthropic Claude`, `Pollinations`, `Experiential Labs`), while `soar-telegram-hitl` renders structured HTML Telegram alerts with inline approval keyboards.

**SQLite WAL persistence, cron scheduler & retention**

Stores flows, executions, and node states in SQLite WAL (or PostgreSQL) with automatic execution pruning via `Z8_EXECUTIONS_RETENTION_DAYS`, paired with a built-in cron scheduler supporting Indonesian timezones (`GENERIC_TIMEZONE=Asia/Makassar`, `Asia/Jakarta`, `Asia/Jayapura`).

**WASM plugin sandbox & encrypted credential vault**

Custom plugins execute inside an isolated `wasmtime` sandbox with strict CPU fuel, wall-clock timeout, and memory ceilings (no ungranted network, filesystem, or clock access). Secrets are encrypted at rest with AES-256-GCM.

---

## Visual Editor (WUI)

The embedded str8-flow Web UI follows the same light-mode OpenSearch UI (`OUI`) design system as the main str8 console, providing live WebSocket node state updates, playbook import/export, credential management, and per-node inspection.

**SOAR Workflows directory**

![str8-flow Workflows](assets/str8-flow-workflows.png)

**Visual DAG editor & Confidence Matrix configuration (`Deteksi Malware`)**

![str8-flow Visual DAG Editor](assets/str8-flow-editor.png)

---

## Native SOAR Nodes

Six native Rust node types in [`crates/z8run-core/src/nodes/`](crates/z8run-core/src/nodes/) implement the end-to-end str8 alert pipeline:

| Node Type | Source Module | Outputs | Responsibility |
|---|---|---|---|
| **`soar-alert-extract`** | `soar_extract.rs` | `malware`, `chain`, `phishing`, `duplicate`, `output` | Normalizes FIM malware alerts, Sysmon `process_chain.rs` (`110001-110099`), phishing URLs, and suppresses temporary browser artifacts (`*.part`, `*.crdownload`) and 5-minute duplicates. |
| **`soar-intel-cache`** | `soar_cache.rs` | `hit`, `miss`, `output`, `empty` | Checks/stores local & `fleet-monitor` differential-TTL verdict cache and executes live OSINT queries (VirusTotal, MalwareBazaar, OTX, MISP, Google Safe Browsing, URLScan.io). |
| **`soar-confidence-matrix`** | `soar_confidence.rs` | `auto_ar`, `hitl`, `observe` | Evaluates multi-source consensus thresholds synced from `fleet-monitor` runtime policy to route between Autonomous Active Response, HITL Review, or silent Observation. |
| **`soar-ai-triage`** | `soar_ai.rs` | `output` | Fetches active primary/fallback LLM provider config from `fleet-monitor`, builds compact forensic prompts with MITRE ATT&CK hints, and fails over automatically on provider error. |
| **`soar-telegram-hitl`** | `soar_telegram.rs` | `output` | Formats escaped HTML Telegram notifications, renders inline approval buttons (`Isolasi File` / `Blokir Domain` / `Abaikan`), parses callback queries, and enforces HITL escalation SLA. |
| **`soar-fleet-action`** | `soar_fleet.rs` | `output`, `empty`, `error` | Sends telemetry to `/webhook-log`, dispatches containment commands (`quarantine`, `sinkhole`) via `/api/commands`, and registers/resolves pending HITL decisions in `fleet-monitor`. |

## Built-in Nodes (45 Total)

Alongside the 6 SOAR nodes above, str8-flow includes all 39 core workflow nodes (authoritative registry in [`crates/z8run-core/src/nodes/mod.rs`](crates/z8run-core/src/nodes/mod.rs)):

| Category | Count | Nodes |
|---|---|---|
| **Security & SOAR** | 7 | `soar-alert-extract`, `soar-intel-cache`, `soar-confidence-matrix`, `soar-ai-triage`, `soar-telegram-hitl`, `soar-fleet-action`, Sanitize |
| **Input / Trigger** | 5 | HTTP In, Timer, Webhook (HMAC-SHA256 validation), Webhook Trigger, Cron Trigger |
| **Process** | 4 | Function, JSON Transform, HTTP Request (egress-guarded), Filter |
| **Output** | 2 | Debug, HTTP Response |
| **Logic & Control Flow** | 4 | Switch, Delay, If/Else, Loop |
| **Data & Engineering** | 6 | Database (PostgreSQL, MySQL, SQLite), MQTT (TLS), CSV, Aggregator, Batch, Mapper |
| **AI & Agents** | 12 | LLM, Embeddings, Classifier, Prompt Template, Text Splitter, Structured Output, Summarizer, Vector Store, AI Agent, Image Gen, STT, TTS |
| **Communication & CRM** | 5 | Twilio (SMS/Call/Lookup), WhatsApp, Conversation Memory, CRM (HubSpot/Salesforce), Human Handoff |

---

## Architecture

```text
str8-flow/
├── Cargo.toml                  # Rust workspace root (edition 2021, MSRV 1.91)
├── Dockerfile                  # Multi-stage build (frontend build + Rust release with embed-ui)
├── Makefile                    # fmt, clippy, build, test, frontend-check, ci helpers
├── .env.example                # Runtime, rate-limit, egress, SQLite, and WASM sandbox settings
├── crates/
│   ├── z8run-core/             # DAG validator, topological scheduler, strict port router, 45 built-in nodes
│   ├── z8run-storage/          # SQLite WAL / PostgreSQL repository, execution retention & migrations
│   ├── z8run-runtime/          # WebAssembly plugin sandbox (wasmtime 48)
│   └── z8run-api/              # Axum 0.8 REST + /webhook/{slug} compat + cron scheduler + WebSocket /ws/engine
├── bins/
│   └── z8run-cli/              # Standalone CLI binary (init, serve, migrate, plugin, validate, embed-ui)
├── frontend/                   # React 19 + TypeScript + Vite 6 + React Flow 12 + Tailwind OUI editor
└── assets/                     # Editor screenshots and visual assets
```

### Runtime Execution Flow

1. **Webhook / Cron Ingestion**: Incoming alerts hit `POST /webhook/{slug}` (verified via `SOAR_WEBHOOK_SECRET`), `POST /hook/{flow_id}`, or `cron_scheduler.rs`.
2. **DAG Validation & Scheduling**: `z8run-core` compiles connected nodes into topological stages and runs independent branches concurrently on `Tokio`.
3. **Strict Multi-Port Dispatch**: Each executor emits explicit port payloads (`auto_ar`, `hitl`, `observe`, `hit`, `miss`), preventing unbranched or suppressed paths from leaking downstream.
4. **Live WebSocket Telemetry**: `z8run-api` streams per-user `flow_started`, `node_completed`, and `flow_stopped` JSON frames over `ws://localhost:7700/ws/engine`.
5. **Control-Plane Sync**: `soar-fleet-action` persists logs and queued Active Response commands back to `fleet-monitor` (`/webhook-log`, `/api/commands`) and `soar-indexer-rs`.

---

## Declarative str8 Playbooks

In the parent [`str8sec/str8`](https://github.com/str8sec/str8) repository (`soar-flow-workflows/`), five declarative playbooks run directly on str8-flow:

| Playbook | Role |
|---|---|
| `deteksi-malware.json` | 14-node FIM + `process_chain.rs` pipeline with cache lookup, multi-source TI enrichment, confidence matrix, auto-quarantine, AI triage, and Telegram HITL. |
| `deteksi-phishing.json` | URL extraction, Google Safe Browsing / URLScan / VT reputation scoring, AI triage, and host sinkhole escalation. |
| `telegram-callback-handler.json` | Processes inline Telegram analyst callbacks (`isolasi`, `sinkhole`, `abaikan`) from `tg-callback-poller.py` and resolves decision state in `fleet-monitor`. |
| `sla-eskalasi-hitl.json` | Periodic cron monitor escalating overdue `HIGH` HITL alerts that breach analyst response SLA. |
| `proaktif-phishing.json` | Scheduled threat-hunting sync ingesting fresh malicious URLs from URLhaus into proactive defense pipelines. |

---

## Technology Stack

| Component | Stack / Crate Version | Role |
|---|---|---|
| **Runtime & Web API** | Rust `1.91+`, `tokio 1.50`, `axum 0.8`, `tower-http 0.6` | Async DAG runner, `/api/v1/*`, `/webhook/{slug}`, `/hook/*`, WebSocket `/ws/engine` |
| **Persistence** | `sqlx 0.8` (SQLite WAL & PostgreSQL) | Flows, execution history, retention pruning, vault metadata |
| **Plugin Sandbox** | `wasmtime 48` | Resource-bounded WASM node execution |
| **Security & Auth** | `aes-gcm 0.10`, `argon2 0.5`, `jsonwebtoken 10` | Credential vault encryption, password hashing, JWT authentication |
| **Frontend Editor** | React `19.3`, TypeScript `5.7`, Vite `6`, `@xyflow/react 12.11`, Zustand `5`, Tailwind CSS `3.4`, Lucide | OUI light-theme workflow list, DAG editor, CodeMirror panels, Vault UI |

---

## Setup & Quick Start

### 1. Inside the `str8` Stack (Recommended)

`str8-flow` runs as the `soar-flow` service under the `native-core` profile in [`str8sec/str8`](https://github.com/str8sec/str8):

```bash
git clone https://github.com/str8sec/str8-flow.git soar-flow
docker compose --profile native-core up -d --build
```

### 2. From Source (With Embedded WUI)

Requires **Rust 1.91+** and **Node.js 22+**:

```bash
git clone https://github.com/str8sec/str8-flow.git
cd str8-flow
npm --prefix frontend ci && npm --prefix frontend run build
cargo build --release --features embed-ui
./target/release/z8run serve
```

The server listens on `http://127.0.0.1:7700` (or `0.0.0.0:7700` when configured via `Z8_BIND`). For Vite hot-reload during frontend work, run `cargo run --bin z8run -- serve` alongside `npm --prefix frontend run dev` (`:5173`).

### 3. Key Environment Variables

See [`.env.example`](.env.example) for the complete list. Core runtime and SOAR variables:

| Variable | Default | Description |
|---|---|---|
| `Z8_PORT` / `Z8_BIND` | `7700` / `0.0.0.0` | HTTP and WebSocket bind address/port |
| `Z8_DB_URL` | SQLite auto | `sqlite:///app/data/soar-flow.db?mode=rwc` or `postgres://...` |
| `Z8_JWT_SECRET` / `Z8_VAULT_SECRET` | Generated in `$Z8_DATA_DIR/secrets/` | Signing and AES-256-GCM vault keys (set explicitly in production) |
| `Z8_EXECUTIONS_RETENTION_DAYS` | Built-in default | Automatically prunes old execution records in SQLite |
| `Z8_EGRESS_POLICY` / `Z8_EGRESS_ALLOW` | `strict` / empty | SSRF guard blocking private/metadata CIDRs unless explicitly allowlisted (e.g., `127.0.0.1,localhost`) |
| `GENERIC_TIMEZONE` | `UTC` | Cron scheduler timezone (e.g., `Asia/Makassar`, `Asia/Jakarta`, `Asia/Jayapura`) |
| `SOAR_WEBHOOK_SECRET` | Unset | Shared secret checked against `X-SOAR-Webhook-Secret` on `POST /webhook/{slug}` |
| `FLEET_API_URL` / `FLEET_COMMAND_TOKEN` | - | Parent str8 control-plane endpoint (`http://127.0.0.1:8080`) and command auth token |
| `ALERT_LOG_URL` / `MISP_INDEX_URL` | - | Sidecar log ingestion and local MISP OSINT service URLs |

### 4. Health & Webhook Verification

```bash
# Liveness & engine health
curl -s http://127.0.0.1:7700/healthz
curl -s http://127.0.0.1:7700/api/v1/health

# Trigger an n8n-compatible SOAR webhook
curl -X POST http://127.0.0.1:7700/webhook/malware-alert \
  -H "Content-Type: application/json" \
  -H "X-SOAR-Webhook-Secret: $SOAR_WEBHOOK_SECRET" \
  -d '{"agent_id":"001","rule_id":"100002","sha256":"..."}'
```

WebSocket live execution stream: `ws://127.0.0.1:7700/ws/engine` (authenticated via session cookie, isolated per flow owner).

---

## Security & Hardening

- **Egress SSRF Protection**: Outbound HTTP, AI, database, and TI nodes enforce `Z8_EGRESS_POLICY=strict` across DNS resolution and redirects, blocking loopback/private/link-local (`169.254.169.254`) targets unless explicitly allowlisted in `Z8_EGRESS_ALLOW`.
- **Rate Limiting & Body Caps**: Token-bucket rate limiters protect `/api/v1` (`Z8_RATE_LIMIT_API`), `/auth` (`Z8_RATE_LIMIT_AUTH`), and `/webhook` + `/hook` (`Z8_RATE_LIMIT_HOOK`), paired with explicit `DefaultBodyLimit` enforcement.
- **Webhook & Vault Security**: Supports optional `X-SOAR-Webhook-Secret` validation on `/webhook/{slug}`, Argon2 + JWT session auth, and AES-256-GCM encryption for stored API credentials.
- **WASM Containment**: Third-party `.wasm` nodes are bounded by `Z8_PLUGIN_MAX_MEMORY_MB` (`128`), `Z8_PLUGIN_FUEL` (`2000000000`), and `Z8_PLUGIN_TIMEOUT_MS` (`5000`).

---

## Benchmarks & Comparison

Measured against legacy `n8n` inside the live `str8` deployment (`H6` native Rust core benchmark in [`str8sec/str8`](https://github.com/str8sec/str8)):

| Dimension | str8-flow (Native Rust) | n8n (Legacy Baseline) | Shuffle SOAR |
|---|---|---|---|
| **Runtime & Idle Footprint** | **Rust binary (`5.49 MiB` idle RAM)** | Node.js (~370 MB RAM) | Python + Elastic + Postgres (~800 MB RAM) |
| **Native SOAR Primitives** | **6 dedicated SOAR nodes** (no brittle JS glue) | Custom Code nodes per step | Python Shuffle Apps |
| **Plugin Isolation** | **WebAssembly (`wasmtime` sandbox)** | None (Node.js process) | Container per app |
| **Webhook Compatibility** | **`/webhook/{slug}` + `/hook/{flow_id}`** | Native `/webhook/*` | Webhook triggers |
| **Credential Storage** | **AES-256-GCM vault built-in** | Built-in | Separate secrets |

---

## Local Verification & Tests

```bash
# Rust format, Clippy strict lint (-D warnings), build, and full test suite
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all

# Frontend lint/format check (Biome), TypeScript/Vite build, and Vitest
npm --prefix frontend run check
npm --prefix frontend run build
npm --prefix frontend test

# Or run the full Makefile CI target
make ci
```

---

## License & Upstream Attribution

str8-flow is dual-licensed under the **[MIT License](LICENSE)** and **[Apache License 2.0](LICENSE-APACHE)**.

Built upon the open-source **[z8run](https://github.com/z8run/z8run)** visual flow engine by `z8run contributors`, extended and hardened for security orchestration within **[str8sec/str8](https://github.com/str8sec/str8)**.
