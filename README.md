# Ironrail Edge Proxy

**Deterministic Action & MCP Governance Plane for Autonomous AI Agents.**

Ironrail sits transparently between any MCP client (**Claude Code**, **Cursor**, **Codex**, or custom MCP SDK agents) and upstream MCP servers over `stdio` JSON-RPC 2.0. It enforces deterministic policy in a single static Go binary—zero cloud relay, zero external subprocessors, and zero LLM judges in the hot path.

![Ironrail v0.1.0 — Deterministic MCP Action Governance (Dedup, <2ms DLP, Fail-Closed TTY HITL, Audit Report)](docs/demo.gif)

*22-second loop from `v0.1.0` (`stripe.create_refund` dedup, `<2ms` AWS key DLP block, fail-closed `DROP TABLE` TTY HITL deny, local `ironrail report`) — [Watch the full 90-second YouTube walkthrough](https://www.youtube.com/watch?v=TGZ3OHce84o).*

- **Stop Destructive Actions Before Execution:** Fail-closed Tier-2 Human-in-the-Loop (HITL) approvals over your controlling TTY (with optional Slack Block Kit alert webhooks) with single-use `SHA256(tool + canonical_args)` grant binding and Graceful Park resume (`ironrail_check_approval`).
- **Stop Double Refunds & Retry Storms:** Sliding-window mutation deduplication over canonical `key_args` plus a 4-error streak Loop Circuit Breaker and Contour A velocity caps.
- **Stop Secret Leaks in `< 2ms`:** Deterministic regex + Shannon entropy DLP blocks or redacts AWS, Stripe, GitHub, Slack, OpenAI/Anthropic, GCP, PEM, JWT, and database URI secrets before they leave the host.
- **Stop MCP Tool Rug-Pulls:** SHA-256 Tool Schema Pinning hashes every tool's `name`, `description`, and `inputSchema` on `tools/list` and blocks execution if an upstream server silently mutates definitions.
- **Shadow Audit to Proof in 60 Seconds:** Run in fail-open `shadow` mode to generate an append-only `TraceEnvelope` v1 JSONL log and print an executive risk summary via `ironrail report`.

---

## 90-Second Demo

[![Ironrail v0.1.0 — 90-Second Terminal Demo](docs/assets/demo-thumbnail-readme.jpg)](https://www.youtube.com/watch?v=TGZ3OHce84o)

Live terminal walkthrough: Tier-0 read-only pass-through, Tier-1 Stripe refund deduplication, `< 2ms` DLP AWS key block, Tier-2 `DROP TABLE` fail-closed TTY HITL deny, and local `ironrail report`.

---

## Architecture

```mermaid
flowchart LR
    Agent["Agent Harness<br/>(Claude Code / Cursor / Codex)"] -->|JSON-RPC 2.0 stdio| Proxy

    subgraph Proxy["Ironrail Edge Proxy (Single Go Binary, Local / BYOC)"]
        direction LR
        Pin["1. Schema Pinning<br/>SHA-256 Anti-Rug-Pull"] --> DLP["2. Deterministic DLP<br/>< 2ms Regex + Entropy"]
        DLP --> Guard["3. Contour A Guard<br/>Dedup + Loop Breaker"]
        Guard --> HITL["4. Tier-2 HITL Gate<br/>Fail-Closed TTY (+ Slack Alert)"]
    end

    HITL -->|Allowed / Approved| MCP["Upstream MCP Server<br/>(Postgres / Stripe / AWS / GitHub)"]
    Proxy -.->|Append-Only JSONL| Audit["TraceEnvelope v1<br/>(~/.ironrail/audit.jsonl)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full hot-path state machine, Graceful Park sequence diagram, and Open-Core Control Plane seam specification.

---

## 60-Second Quickstart

Requires **Go 1.23+**. Zero Docker, zero Redis, zero external database required.

### 1. Build Ironrail & the Included Demo MCP Server

```bash
git clone https://github.com/ironrail-dev/ironrail.git
cd ironrail
make build
```

Or install the CLI directly:

```bash
go install github.com/ironrail-dev/ironrail/cmd/ironrail@latest
```

### 2. Generate a Starter Policy (`ironrail.yaml`)

```bash
./bin/ironrail init
```

This creates an `ironrail.yaml` (`schema_version: "1"`) aligned with the canonical 3-tier capability model (`tier_0` reads, `tier_1` deduplicated mutations, `tier_2` fail-closed destructive actions).

### 3. Wrap Any MCP Server

Wrap any local `stdio` MCP server by prefixing its command with `ironrail proxy --`:

```bash
./bin/ironrail proxy --config ironrail.yaml -- ./bin/demo-mcp-server
```

To observe without blocking on day one, pass `--mode shadow`:

```bash
./bin/ironrail proxy --config ironrail.yaml --mode shadow -- npx -y @modelcontextprotocol/server-postgres
```

### 4. Generate a Shadow Risk Report

```bash
./bin/ironrail report --days 7
```

Example output:

```text
Ironrail Shadow Risk Report (Window: 7d)
Generated: 2026-12-21T12:00:00Z
------------------------------------------------------------
Total audited MCP calls:      142
Tier-2 destructive calls:     4
Duplicate mutations stopped:  9
Secrets caught by DLP (<2ms): 2
Schema rug-pull drifts:       1
Loop / budget breaker trips:  3
Proxy overhead p95:           0.84 ms
```

---

## Drop-In Integration (Claude Desktop / Cursor / Claude Code)

Wrap any existing `mcpServers` entry without modifying agent prompts or upstream MCP servers. See [examples/claude_desktop_config.json](examples/claude_desktop_config.json):

```json
{
  "mcpServers": {
    "production-postgres": {
      "command": "ironrail",
      "args": [
        "proxy",
        "--config",
        "/path/to/ironrail.yaml",
        "--harness",
        "claude-desktop",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-postgres",
        "postgresql://readonly@db.internal:5432/app"
      ]
    }
  }
}
```

---

## Policy Configuration (`ironrail.yaml`)

Ironrail validates `ironrail.yaml` strictly (`KnownFields(true)`) and rejects any `tier_2` rule where `hitl.fail_mode` is not `"closed"`. Full schema reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

```yaml
schema_version: "1"
org: "acme-corp"

modules:
  mcp_gateway: enforce   # off | shadow | enforce
  llm_finops: off
  code_guard: off
  ci_auto_heal: off

policies:
  dlp:
    enabled: true
    mode: block          # block | redact
    entropy_min: 4.5

  mcp:
    schema_pinning: enforce
    default_tier: tier_1
    tools:
      - match: "postgres.query_readonly|github.get_*|*.list_*|*.read_*"
        tier: tier_0

      - match: "stripe.create_refund"
        tier: tier_1
        dedup:
          enabled: true
          window_sec: 300
          key_args: ["charge_id", "amount"]

      - match: "postgres.execute_ddl|postgres.execute_sql|aws.delete_*|github.force_push"
        tier: tier_2
        hitl:
          channel: "#secops-approvals"
          sync_wait_sec: 45
          ttl_sec: 900
          fail_mode: closed

  budgets:
    action_limits:
      max_tool_calls_per_session: 100
      max_mutations_per_minute: 10
      max_mutations_per_session: 25
      error_streak_circuit_breaker: 4
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `ironrail init [--output ironrail.yaml] [--force]` | Writes a starter `schema_version: "1"` policy file (`0600` permissions). |
| `ironrail proxy [--config path] [--mode off\|shadow\|enforce] [--audit-log path] [--pins-file path] [--slack-webhook url] [--actor id] [--harness name] -- <cmd> [args...]` | Runs the transparent bidirectional MCP `stdio` governance proxy. |
| `ironrail report [--audit-log path] [--days 7] [--format text\|json]` | Aggregates local `TraceEnvelope` v1 JSONL logs into a Shadow Risk Report. |
| `ironrail version` | Prints the compiled Ironrail version and commit hash. |

Environment variables:
- `IRONRAIL_SLACK_WEBHOOK_URL`: Optional Slack Incoming Webhook URL for Tier-2 Block Kit interception cards.
- `IRONRAIL_ACTOR`: Overrides the local OS actor identifier recorded in `TraceEnvelope.actor.human_id`.
- `IRONRAIL_NO_TTY`: Set to `1` in headless/CI environments to disable local TTY prompts (Tier-2 calls fail closed immediately).

---

## Security & Performance Invariants

- **Zero `stdout` Pollution:** Inside `ironrail proxy`, `os.Stdout` is strictly reserved for newline-delimited JSON-RPC 2.0 frames. Diagnostics go to `os.Stderr`; Local TTY approvals read/write directly to `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows).
- **Zero External Telemetry:** Zero outbound network calls unless you explicitly configure `--slack-webhook`.
- **Sub-2ms Deterministic DLP:** Regex + Shannon entropy scanning with zero external API calls.
- **Cryptographic Single-Use Approvals:** Parked Tier-2 requests are bound to `SHA256(tool_name + canonical_args)` and transition atomically from `APPROVED` to `CONSUMED` upon single execution.

For the CISO threat model and vulnerability disclosure policy, see [SECURITY.md](SECURITY.md).

---

## Open-Source Edge vs. Commercial Control Plane

Ironrail follows a strict **Open-Core** architecture. Every core runtime guardrail for a single developer workstation is free forever under the **Apache License 2.0**. Organizations governing multi-engineer fleets, shared production MCP infrastructure, and SOC 2 / ISO 27001 / EU AI Act compliance deploy the self-hosted **Ironrail Commercial Control Plane** inside their own VPC:

| Capability | Community Edge (This Repo, Apache 2.0) | Team (`$14,400/yr`, <= 30 eng) | Growth (`$28,000/yr`, 31–150 eng) | Enterprise BYOC (`$60,000+/yr`, 150+ eng) |
| :--- | :---: | :---: | :---: | :---: |
| Deterministic MCP `stdio` Proxy & `< 2ms` DLP | Included | Included | Included | Included |
| Anti-Rug-Pull SHA-256 Schema Pinning | Local JSON | Fleet-Enforced | Fleet-Enforced | Fleet-Enforced |
| Sliding-Window Dedup & 4-Error Loop Breaker | In-Memory | Shared Postgres | Shared Postgres | HA Cluster |
| Tier-2 HITL Approvals | Local TTY + Slack Alert | Interactive Slack + Anti-Self-Approval | Multi-Channel + Escalation | Custom Approval Routing |
| Secretless VPC Credential Injection (Zero Laptop Keys) | — | Included | Included | Customer KMS / HSM |
| Ed25519 Signed Fleet Policy Lock & `/ironrail freeze` | — | Included | Included | Multi-BU Governance |
| OIDC / SAML SSO & RBAC | — | OIDC SSO | 4-Role RBAC + CI Service Accounts | SAML + SCIM |
| Tamper-Evident Audit & SIEM Export | Local JSONL + CLI Report | 30-Day Retained Log | 365-Day Ed25519 Merkle + OTLP / Webhook | Custom Retention + Legal Hold |
| Two-Contour `llm-proxy` Token FinOps | Contour A (Action Caps) | Contour A | Contour A + Contour B (`llm-proxy`) | Multi-BU FinOps |

Teams evaluating enterprise rollout can start with the **7-Day Agent Risk Audit Sprint (`$3,000` one-time)**—deploying shadow-mode telemetry across a pilot group and receiving an executive risk report, with 100% of the sprint fee credited toward an annual Team or Growth contract within 60 days.

---

## License & Trademarks

- **Source Code:** Licensed under the [Apache License 2.0](LICENSE).
- **Trademarks & Brand Assets:** Per Section 6 of the Apache License 2.0, the `Ironrail™` wordmark and Split I-Beam Gate logo mark are excluded from the open-source license. See [TRADEMARK.md](TRADEMARK.md) and [NOTICE](NOTICE).
- **Contributions:** All contributions require DCO sign-off (`git commit -s`). See [CONTRIBUTING.md](CONTRIBUTING.md).
