# Configuration Reference (`ironrail.yaml` v1)

Ironrail uses a strict YAML parser (`KnownFields(true)`). Any unknown key or invalid enum causes startup to fail immediately rather than silently ignoring misspelled security rules.

---

## Top-Level Schema

```yaml
schema_version: "1"      # Required. Must be "1".
org: "acme-corp"         # Optional. Default: "local-dev". Recorded in TraceEnvelope.org_id.

modules:
  mcp_gateway: enforce   # off | shadow | enforce (default: shadow)
  llm_finops: off        # Reserved for Contour B llm-proxy
  code_guard: off        # Reserved for Phase 2 Code Guard
  ci_auto_heal: off      # Reserved for Phase 3 Auto-Heal
```

### Module Modes

| Mode | Behavior |
| :--- | :--- |
| `off` | Transparent pass-through; all interception disabled. |
| `shadow` | **Fail-open** telemetry mode. Evaluates schema pins, DLP, and tool tiers, writes `SHADOW_OBSERVE` traces to `audit.jsonl`, and forwards all traffic upstream. |
| `enforce` | **Deterministic enforcement.** Blocks schema rug-pulls, blocks/redacts DLP secrets, enforces Contour A caps & dedup, and requires fail-closed HITL for `tier_2`. |

---

## `policies.dlp`

Deterministic `< 2ms` regex + Shannon entropy scanner inspecting all nested JSON strings in `tools/call` arguments.

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `false` (`true` in `ironrail init`) | Enables or disables secret scanning. |
| `mode` | `string` | `"block"` | `"block"` rejects the tool call (`-32001`); `"redact"` replaces detected secrets with `[IRONRAIL_REDACTED]` before forwarding. |
| `entropy_min` | `float64` | `4.5` | Minimum Shannon entropy (bits/char) for flagging unknown high-entropy tokens (28–256 chars, mixed alphanumeric). |
| `allowlist_regex` | `[]string` | `[]` | Regular expressions for known-safe test fixtures excluded from DLP findings. |

Built-in regex detectors cover: AWS Access Key IDs (`AKIA`/`ASIA`/`AIDA`/`AROA`), Stripe secret/restricted keys (`sk_live_`, `rk_live_`, `sk_test_`), GitHub PATs (`ghp_`, `github_pat_`), Slack tokens (`xox*`), OpenAI/Anthropic API keys (`sk-`), GCP API keys (`AIza`), PEM private keys, JWT bearer tokens, and database connection URIs containing embedded passwords.

---

## `policies.mcp`

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `schema_pinning` | `string` | Inherits `modules.mcp_gateway` | `off`, `shadow`, or `enforce`. Pins SHA-256 of each tool's `name`, `description`, and `inputSchema` on `tools/list`. |
| `default_tier` | `string` | `"tier_1"` | Tier assigned to tools that match no explicit rule in `policies.mcp.tools`. |
| `tools` | `[]ToolRule` | `[]` | Ordered list of tool rules. First matching rule wins. |

### `policies.mcp.tools[]`

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `match` | `string` | Yes | Pipe-delimited glob patterns (e.g., `"postgres.execute_ddl\|aws.delete_*"`). Supports `*` and `**` suffix matching. |
| `tier` | `string` | Yes | `"tier_0"` (read-only), `"tier_1"` (mutation), or `"tier_2"` (destructive / HITL). |
| `dedup.enabled` | `bool` | No | Enables sliding-window mutation deduplication. |
| `dedup.window_sec` | `int` | No | Deduplication cache window in seconds (default: `300`). |
| `dedup.key_args` | `[]string` | No | Argument keys hashed for deduplication. Volatile keys not listed (such as `reason` or timestamps) are ignored. When omitted, all arguments are hashed. |
| `hitl.channel` | `string` | No | Target approval channel label (e.g., `"#secops-approvals"`). |
| `hitl.sync_wait_sec` | `int` | No | Seconds to wait synchronously for human approval before timing out or parking (default: `45`). |
| `hitl.ttl_sec` | `int` | No | Maximum lifetime of a parked approval request in seconds (default: `900`). |
| `hitl.fail_mode` | `string` | No | Must be `"closed"` for `tier_2` (default: `"closed"`). Any other value is rejected at config load time. |

---

## `policies.budgets`

### `action_limits` (Contour A — 100% BYOA)

Works with any subscription-based or local agent harness without needing LLM API keys.

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `max_tool_calls_per_session` | `int` | `0` (unlimited; `100` in `init`) | Hard cap on total admitted MCP tool calls in a single proxy session. |
| `max_mutations_per_minute` | `int` | `0` (unlimited; `10` in `init`) | Sliding 60-second velocity limit on `tier_1` + `tier_2` calls. |
| `max_mutations_per_session` | `int` | `0` (unlimited; `25` in `init`) | Total session cap on `tier_1` + `tier_2` calls. |
| `error_streak_circuit_breaker` | `int` | `4` | Consecutive upstream errors on the same tool that trip the circuit breaker open (must be `>= 1`). |

### `llm_limits` (Contour B — Reserved)

Reserved in `schema_version: "1"` for Commercial Control Plane / `ironrail llm-proxy` token spend governance:

- `session_budget_usd` (`float64`)
- `team_daily_budget_usd` (`float64`)
