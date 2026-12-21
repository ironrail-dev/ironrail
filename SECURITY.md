# Security Policy & CISO 5-Minute Architecture Brief

Ironrail Edge Proxy is engineered as a **zero-egress, deterministic security boundary** between autonomous AI agents (Claude Code, Cursor, Codex, custom MCP SDKs) and production tools.

## 1. Data Residency & Zero Egress Guarantee

- **100% Local Execution:** The Apache 2.0 `ironrail` binary runs strictly on the developer workstation or inside your private VPC/container runtime.
- **Zero External Telemetry:** Ironrail makes **zero outbound network requests** by default. There is no phone-home analytics, no SaaS proxy, and no third-party LLM judge in the hot path.
- **Zero Subprocessors:** The open-source edge proxy has **0 external subprocessors**. The sole optional outbound HTTP call is a user-configured `IRONRAIL_SLACK_WEBHOOK_URL` for Tier-2 Slack Block Kit alerts.
- **Minimal Supply Chain:** Built with the Go standard library plus a single permissive dependency (`gopkg.in/yaml.v3`). Zero GPL/AGPL transitive dependencies.

## 2. Threat Model & Deterministic Controls

| Threat Vector | Ironrail Mitigation | Enforcement Mechanism | Latency Target |
| :--- | :--- | :--- | :--- |
| **Destructive Agent Tool Calls** (`DROP TABLE`, `aws.delete_*`, `force_push`) | Tier-2 Human-in-the-Loop Gate | Fail-closed local controlling TTY (`/dev/tty` or `CONIN$`/`CONOUT$`) + single-use `SHA256(tool + canonical_args)` grant binding | Synchronous short-wait + Graceful Park |
| **MCP Tool Rug-Pull / Prompt Injection** | Anti-Rug-Pull Schema Pinning | Deterministic SHA-256 digest of `name + description + inputSchema` on `tools/list`; blocks `tools/call` on drift | `< 0.5 ms` |
| **Secret & Credential Exfiltration** | Deterministic Regex + Shannon Entropy DLP | Scans all nested JSON tool arguments for AWS/Stripe/GitHub/Slack/OpenAI/GCP/PEM/JWT/DB-URI credentials + high-entropy tokens (`>= 4.5` bits/char) | `< 2 ms` |
| **Runaway Retry Loops & Double Refunds** | Contour A Sliding-Window Dedup + Circuit Breaker | `key_args` canonical SHA-256 deduplication (`NEW`/`IN_FLIGHT`/`COMPLETED`/`UNKNOWN_OUTCOME`), 4-error streak circuit breaker, per-minute/session mutation caps | `< 0.5 ms` |
| **JSON-RPC Stream Hijacking / Corruption** | Strict `stdio` Isolation | `os.Stdout` is strictly reserved for JSON-RPC 2.0 frames; all diagnostics write to `os.Stderr`; HITL prompts use controlling TTY directly | N/A |

## 3. Fail-Open vs. Fail-Closed Invariants

| Component / Mode | Failure Behavior | Rationale |
| :--- | :--- | :--- |
| `modules.mcp_gateway: shadow` | **Fail-Open** | Safe zero-friction rollout; records full `TraceEnvelope` v1 telemetry without blocking developer workflows. |
| `tier_0` (Read-only tools) | **Fail-Open** (subject to DLP & Schema Pinning) | Zero friction for read operations while preventing credential leakage and tool rug-pulls. |
| `tier_1` (Mutations, `UNKNOWN_OUTCOME`) | **Fail-Closed** | If an in-flight mutation lease expires without confirmation, retries are rejected to prevent double financial charges or state corruption. |
| `tier_2` (Destructive HITL) | **Strict Fail-Closed** | Configuration validation rejects any `tier_2` rule with `fail_mode != "closed"`. Missing TTY, approval timeout, argument digest mismatch, or grant replay always blocks execution. |

## 4. Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report security findings privately to **security@ironrail.dev** with:

1. A clear description of the vulnerability and affected package/version.
2. Minimal reproduction steps or a proof-of-concept JSON-RPC payload.
3. Expected vs. actual enforcement behavior.

We acknowledge vulnerability reports within **24 business hours**, provide an initial triage assessment within **72 hours**, and coordinate responsible disclosure once a patched release is available.
