# Ironrail Architecture

This document describes the internal architecture of the **Ironrail Edge Proxy** (Apache 2.0) and its immutable integration seams with the self-hosted **Ironrail Commercial Control Plane**.

---

## 1. Design Goals & Non-Negotiable Constraints

1. **Zero-Friction Drop-In:** Wrap any MCP `stdio` server (`ironrail proxy -- <cmd>`) without changing agent prompts, model providers, or upstream MCP server code.
2. **Deterministic Hot Path:** Zero LLM calls, zero external network dependencies, and `< 2ms` median policy + DLP evaluation overhead.
3. **Strict `stdio` Channel Separation:** `os.Stdout` carries only newline-delimited JSON-RPC 2.0 frames. Diagnostics emit to `os.Stderr`. Interactive HITL prompts bind directly to `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows).
4. **Fail-Closed Destructive Boundary:** Any Tier-2 configuration error, missing TTY, timeout, argument digest mismatch, or grant replay blocks execution deterministically.

---

## 2. Package Layout

```text
cmd/ironrail/            CLI entrypoint (init, proxy, report, version)
internal/
  config/                ironrail.yaml v1 parser, strict validation, glob rule matcher
  dlp/                   Compiled regex + Shannon entropy scanner & redactor (< 2ms)
  schema/                Anti-Rug-Pull SHA-256 tool schema pin store (atomic disk sync)
  guard/                 Contour A sliding-window dedup, loop circuit breaker, velocity caps
  hitl/                  Approver interface, parked grant-token store, Local TTY, Slack Block Kit
  audit/                 TraceEnvelope v1 append-only JSONL writer & Shadow Risk Report builder
  proxy/                 Bidirectional MCP JSON-RPC 2.0 stdio proxy & virtual resume tool
examples/
  demo-mcp-server/       Self-contained MCP server exposing Tier 0, Tier 1, and Tier 2 tools
```

---

## 3. Request Interception Pipeline (`tools/call`)

Every incoming JSON-RPC 2.0 `tools/call` message traverses a strict five-stage deterministic pipeline:

```mermaid
flowchart TD
    In["Incoming tools/call"] --> Virtual{"Is tool ==<br/>ironrail_check_approval?"}
    Virtual -->|Yes| Resume["Validate single-use grant<br/>& replay parked frame"]
    Virtual -->|No| Pin{"1. Schema Drift<br/>detected?"}

    Pin -->|Yes + enforce| BlockPin["Reject -32001<br/>IRONRAIL_SCHEMA_DRIFT"]
    Pin -->|Clean| DLP{"2. DLP Scan<br/>(< 2ms)"}

    DLP -->|Match + block + enforce| BlockDLP["Reject -32001<br/>IRONRAIL_DLP_BLOCKED"]
    DLP -->|Match + redact + enforce| Redact["Replace secret with<br/>[IRONRAIL_REDACTED]"]
    DLP -->|Clean| Shadow{"Mode == shadow?"}
    Redact --> Shadow

    Shadow -->|Yes| LogShadow["Write SHADOW_OBSERVE<br/>Forward Fail-Open"]
    Shadow -->|No, enforce| Budget{"3. Contour A<br/>Circuit Breaker & Caps"}

    Budget -->|Exceeded| BlockGuard["Reject -32001<br/>IRONRAIL_GUARDRAIL_TRIPPED"]
    Budget -->|OK| Dedup{"4. Tier-1 Dedup<br/>Enabled?"}

    Dedup -->|COMPLETED| ReturnCache["Return cached result<br/>(ironrail_deduplicated: true)"]
    Dedup -->|IN_FLIGHT / UNKNOWN| BlockDedup["Reject -32001<br/>Fail-Closed"]
    Dedup -->|NEW / Disabled| Tier2{"5. Tier == tier_2?"}

    Tier2 -->|No| Forward["Forward to Upstream MCP"]
    Tier2 -->|Yes| HITL["Request HITL Approval<br/>(TTY / Slack / Control Plane)"]
    HITL -->|APPROVED| Forward
    HITL -->|PENDING| Park["Park call + return<br/>APPROVAL_PENDING + approval_id"]
    HITL -->|DENIED / EXPIRED / ERR| BlockHITL["Reject -32001<br/>IRONRAIL_HITL_DENIED"]
```

---

## 4. Adaptive Hybrid HITL & Graceful Park

MCP clients enforce short RPC timeouts (typically 30–60 seconds), while human approvals in Slack or on-call channels may take several minutes. Ironrail bridges this gap with **Adaptive Hybrid HITL**:

```mermaid
sequenceDiagram
    participant Agent as Agent Harness
    participant Proxy as Ironrail Edge Proxy
    participant Human as Operator (TTY / Slack)
    participant MCP as Upstream MCP Server

    Agent->>Proxy: tools/call postgres.execute_ddl(sql)
    Proxy->>Proxy: Compute SHA256(tool + canonical_args)
    Proxy->>Human: Request Approval (SyncWait = 45s)

    alt Fast Human Response (<= 45s)
        Human-->>Proxy: APPROVED (single-use grant)
        Proxy->>MCP: Forward original tools/call
        MCP-->>Proxy: Tool Result
        Proxy-->>Agent: Tool Result
    else Async Escalation (PENDING)
        Proxy->>Proxy: Park raw JSON-RPC call + ArgsSHA256
        Proxy-->>Agent: APPROVAL_PENDING + approval_id
        Note over Human: Approver confirms 3 minutes later
        Agent->>Proxy: tools/call ironrail_check_approval(approval_id)
        Proxy->>Proxy: Verify APPROVED + TTL + ArgsSHA256 -> CONSUMED
        Proxy->>MCP: Replay exact parked call (rewritten RPC ID)
        MCP-->>Proxy: Tool Result
        Proxy-->>Agent: Tool Result
    end
```

When `tools/list` passes through the proxy, Ironrail automatically appends the virtual `ironrail_check_approval` tool schema so the agent knows how to resume parked Tier-2 approvals without custom prompting.

---

## 5. Sliding-Window Deduplication State Machine

For mutating Tier-1 tools (such as `stripe.create_refund`), agents frequently retry after transient network hiccups while slightly changing non-essential fields like `"reason"`.

1. **Canonical Key:** `SHA256(org_id \0 actor_id \0 session_id \0 tool_name \0 canonical_json(key_args))`.
2. **State Transitions:**
   - `NEW -> IN_FLIGHT`: Acquires an execution lease (60s default) and forwards upstream.
   - `IN_FLIGHT -> COMPLETED`: On upstream success, caches the JSON-RPC result for `window_sec`. Subsequent retries return the cached receipt stamped with `"ironrail_deduplicated": true`.
   - `IN_FLIGHT -> deleted`: On explicit upstream error (`error != nil` or `isError == true`), releases the lock so the agent can retry (bounded by the 4-error Loop Circuit Breaker).
   - `IN_FLIGHT -> UNKNOWN_OUTCOME`: If the execution lease expires without a confirmed upstream response, transitions **fail-closed** for the remainder of the window to prevent double financial execution.

---

## 6. Immutable Open-Core Seams

To ensure zero migration friction from the Apache 2.0 Edge Proxy to the self-hosted Commercial Control Plane, two schemas are frozen at v1:

1. **`ironrail.yaml` (`schema_version: "1"`):** Declarative policy document shared across local workstations and Ed25519-signed Control Plane fleet bundles.
2. **`TraceEnvelope` v1 (`internal/audit/trace.go`):** OpenTelemetry / OTLP-aligned audit event schema written locally to `~/.ironrail/audit.jsonl` and streamed unchanged to enterprise Postgres Merkle ledgers and SIEM collectors (Datadog, Splunk, Elastic).
