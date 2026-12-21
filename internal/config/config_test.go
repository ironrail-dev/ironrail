package config

import (
	"strings"
	"testing"
)

const canonicalSRDYAML = `
schema_version: "1"
org: "acme-corp"

modules:
  mcp_gateway: enforce
  llm_finops: off
  code_guard: off
  ci_auto_heal: off

policies:
  dlp:
    enabled: true
    mode: block
    entropy_min: 4.5
    allowlist_regex:
      - "^EXAMPLE_TEST_KEY_"

  mcp:
    schema_pinning: enforce
    default_tier: tier_1
    tools:
      - match: "postgres.query_readonly|github.get_*|*.list_*"
        tier: tier_0

      - match: "stripe.create_refund"
        tier: tier_1
        dedup:
          enabled: true
          window_sec: 300
          key_args: ["charge_id", "amount"]

      - match: "postgres.execute_ddl|aws.delete_*|github.force_push"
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
`

func TestParseCanonicalSRD(t *testing.T) {
	cfg, err := Parse([]byte(canonicalSRDYAML))
	if err != nil {
		t.Fatalf("Parse canonical SRD YAML failed: %v", err)
	}
	if cfg.Org != "acme-corp" {
		t.Fatalf("expected org acme-corp, got %q", cfg.Org)
	}
	if cfg.Modules.MCPGateway != ModeEnforce {
		t.Fatalf("expected mcp_gateway enforce, got %q", cfg.Modules.MCPGateway)
	}

	readPol := cfg.ResolveTool("github.get_issue")
	if readPol.Tier != Tier0 {
		t.Fatalf("expected tier_0 for github.get_issue, got %q", readPol.Tier)
	}

	refundPol := cfg.ResolveTool("stripe.create_refund")
	if refundPol.Tier != Tier1 || !refundPol.Dedup.Enabled || refundPol.Dedup.WindowSec != 300 {
		t.Fatalf("unexpected stripe.create_refund policy: %+v", refundPol)
	}
	if len(refundPol.Dedup.KeyArgs) != 2 || refundPol.Dedup.KeyArgs[0] != "charge_id" {
		t.Fatalf("unexpected dedup key_args: %v", refundPol.Dedup.KeyArgs)
	}

	ddlPol := cfg.ResolveTool("aws.delete_bucket")
	if ddlPol.Tier != Tier2 || ddlPol.HITL.FailMode != "closed" || ddlPol.HITL.SyncWaitSec != 45 {
		t.Fatalf("unexpected aws.delete_bucket policy: %+v", ddlPol)
	}

	fallbackPol := cfg.ResolveTool("custom.unknown_tool")
	if fallbackPol.Tier != Tier1 || fallbackPol.RuleRef != "policies.mcp.default_tier" {
		t.Fatalf("unexpected default fallback policy: %+v", fallbackPol)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	raw := `
schema_version: "1"
org: "acme"
unknown_top_field: true
modules:
  mcp_gateway: shadow
`
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("expected error for unknown YAML field, got nil")
	}
}

func TestParseRejectsUnsafeTier2FailOpen(t *testing.T) {
	raw := `
schema_version: "1"
modules:
  mcp_gateway: enforce
policies:
  mcp:
    tools:
      - match: "postgres.execute_ddl"
        tier: tier_2
        hitl:
          fail_mode: open
`
	_, err := Parse([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), `fail_mode must be "closed"`) {
		t.Fatalf("expected fail_mode closed validation error, got: %v", err)
	}
}

func TestParseAppliesSafeDefaults(t *testing.T) {
	raw := `schema_version: "1"`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Modules.MCPGateway != ModeShadow {
		t.Fatalf("expected default mode shadow, got %q", cfg.Modules.MCPGateway)
	}
	if cfg.Policies.DLP.Mode != DLPBlock {
		t.Fatalf("expected default DLP mode block, got %q", cfg.Policies.DLP.Mode)
	}
	if cfg.Policies.Budgets.ActionLimits.ErrorStreakCircuitBreaker != 4 {
		t.Fatalf("expected default circuit breaker 4, got %d", cfg.Policies.Budgets.ActionLimits.ErrorStreakCircuitBreaker)
	}
}

func TestMatchPatternList(t *testing.T) {
	cases := []struct {
		expr   string
		target string
		want   bool
	}{
		{"postgres.execute_ddl|aws.delete_*", "aws.delete_rds", true},
		{"postgres.execute_ddl|aws.delete_*", "aws.describe_rds", false},
		{"*.list_*", "s3.list_buckets", true},
		{"aws.**", "aws.ec2.terminate_instance", true},
		{"*", "anything", true},
	}
	for _, tc := range cases {
		if got := MatchPatternList(tc.expr, tc.target); got != tc.want {
			t.Errorf("MatchPatternList(%q, %q) = %v, want %v", tc.expr, tc.target, got, tc.want)
		}
	}
}
