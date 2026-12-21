// Package config loads, validates, and evaluates declarative Ironrail policy
// files (ironrail.yaml, schema_version "1").
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// SchemaVersionV1 is the canonical configuration schema version shared across
// Phase 1 (MCP Gateway & FinOps), Phase 2 (Code Guard), and Phase 3 (Auto-Heal).
const SchemaVersionV1 = "1"

// Mode controls the enforcement posture of a module or policy check.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// Tier classifies the operational risk of an MCP tool invocation.
type Tier string

const (
	Tier0 Tier = "tier_0" // Read-only: passes at wire speed, audited.
	Tier1 Tier = "tier_1" // Mutation: deduplicated + loop/velocity guarded.
	Tier2 Tier = "tier_2" // Destructive / High-impact: requires HITL approval, fail-closed.
)

// DLPMode determines whether detected secrets are blocked or redacted.
type DLPMode string

const (
	DLPBlock  DLPMode = "block"
	DLPRedact DLPMode = "redact"
)

// Config represents the root ironrail.yaml v1 policy document.
type Config struct {
	SchemaVersion string        `yaml:"schema_version"`
	Org           string        `yaml:"org"`
	Modules       ModulesConfig `yaml:"modules"`
	Policies      Policies      `yaml:"policies"`
}

// ModulesConfig toggles individual Ironrail governance planes.
type ModulesConfig struct {
	MCPGateway Mode `yaml:"mcp_gateway"`
	LLMFinOps  Mode `yaml:"llm_finops,omitempty"`
	CodeGuard  Mode `yaml:"code_guard,omitempty"`
	CIAutoHeal Mode `yaml:"ci_auto_heal,omitempty"`
}

// Policies defines deterministic security and runtime controls.
type Policies struct {
	DLP     DLPConfig     `yaml:"dlp"`
	MCP     MCPPolicy     `yaml:"mcp"`
	Budgets BudgetsConfig `yaml:"budgets"`
}

// DLPConfig configures the deterministic <2ms regex + Shannon entropy scanner.
type DLPConfig struct {
	Enabled        bool     `yaml:"enabled"`
	Mode           DLPMode  `yaml:"mode"`
	EntropyMin     float64  `yaml:"entropy_min,omitempty"`
	AllowlistRegex []string `yaml:"allowlist_regex,omitempty"`
}

// MCPPolicy governs MCP tool schema pinning, default risk tier, and per-tool rules.
type MCPPolicy struct {
	SchemaPinning Mode       `yaml:"schema_pinning"`
	DefaultTier   Tier       `yaml:"default_tier"`
	Tools         []ToolRule `yaml:"tools"`
}

// ToolRule matches one or more MCP tool names (pipe-delimited glob patterns)
// and assigns a capability tier, deduplication rules, and HITL settings.
type ToolRule struct {
	Match string       `yaml:"match"`
	Tier  Tier         `yaml:"tier"`
	Dedup *DedupConfig `yaml:"dedup,omitempty"`
	HITL  *HITLConfig  `yaml:"hitl,omitempty"`
}

// DedupConfig configures sliding-window mutation deduplication.
type DedupConfig struct {
	Enabled   bool     `yaml:"enabled"`
	WindowSec int      `yaml:"window_sec"`
	KeyArgs   []string `yaml:"key_args,omitempty"`
}

// HITLConfig configures human-in-the-loop approval semantics for Tier 2 calls.
type HITLConfig struct {
	Channel     string `yaml:"channel,omitempty"`
	SyncWaitSec int    `yaml:"sync_wait_sec,omitempty"`
	TTLSec      int    `yaml:"ttl_sec,omitempty"`
	FailMode    string `yaml:"fail_mode,omitempty"` // Must be "closed" for Tier 2
}

// BudgetsConfig defines Two-Contour FinOps & runtime safety limits.
type BudgetsConfig struct {
	ActionLimits ActionLimits `yaml:"action_limits"`
	LLMLimits    LLMLimits    `yaml:"llm_limits,omitempty"`
}

// ActionLimits enforces Contour A (100% BYOA) tool-call and loop limits.
type ActionLimits struct {
	MaxToolCallsPerSession    int `yaml:"max_tool_calls_per_session"`
	MaxMutationsPerMinute     int `yaml:"max_mutations_per_minute"`
	MaxMutationsPerSession    int `yaml:"max_mutations_per_session"`
	ErrorStreakCircuitBreaker int `yaml:"error_streak_circuit_breaker"`
}

// LLMLimits reserves Contour B (BYOK / ironrail llm-proxy) token spend quotas.
type LLMLimits struct {
	SessionBudgetUSD   float64 `yaml:"session_budget_usd,omitempty"`
	TeamDailyBudgetUSD float64 `yaml:"team_daily_budget_usd,omitempty"`
}

// ResolvedToolPolicy is the concrete, defaulted policy applied to a specific tool call.
type ResolvedToolPolicy struct {
	RuleRef string
	Tier    Tier
	Dedup   DedupConfig
	HITL    HITLConfig
}

// DefaultConfig returns a safe, production-aligned shadow-mode baseline.
func DefaultConfig() *Config {
	return &Config{
		SchemaVersion: SchemaVersionV1,
		Org:           "local-dev",
		Modules: ModulesConfig{
			MCPGateway: ModeEnforce,
			LLMFinOps:  ModeOff,
			CodeGuard:  ModeOff,
			CIAutoHeal: ModeOff,
		},
		Policies: Policies{
			DLP: DLPConfig{
				Enabled:    true,
				Mode:       DLPBlock,
				EntropyMin: 4.5,
			},
			MCP: MCPPolicy{
				SchemaPinning: ModeEnforce,
				DefaultTier:   Tier1,
				Tools: []ToolRule{
					{
						Match: "postgres.query_readonly|github.get_*|*.list_*|*.read_*",
						Tier:  Tier0,
					},
					{
						Match: "stripe.create_refund",
						Tier:  Tier1,
						Dedup: &DedupConfig{
							Enabled:   true,
							WindowSec: 300,
							KeyArgs:   []string{"charge_id", "amount"},
						},
					},
					{
						Match: "postgres.execute_ddl|postgres.execute_sql|aws.delete_*|aws.scale_*|github.force_push",
						Tier:  Tier2,
						HITL: &HITLConfig{
							Channel:     "#secops-approvals",
							SyncWaitSec: 45,
							TTLSec:      900,
							FailMode:    "closed",
						},
					},
				},
			},
			Budgets: BudgetsConfig{
				ActionLimits: ActionLimits{
					MaxToolCallsPerSession:    100,
					MaxMutationsPerMinute:     10,
					MaxMutationsPerSession:    25,
					ErrorStreakCircuitBreaker: 4,
				},
			},
		},
	}
}

// Load reads, parses, normalizes, and validates an ironrail.yaml file from disk.
func Load(filePath string) (*Config, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", filePath, err)
	}
	return Parse(raw)
}

// Parse decodes raw YAML bytes into a validated Config.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse ironrail.yaml: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Org == "" {
		c.Org = "local-dev"
	}
	if c.Modules.MCPGateway == "" {
		c.Modules.MCPGateway = ModeShadow
	}
	if c.Policies.DLP.Mode == "" {
		c.Policies.DLP.Mode = DLPBlock
	}
	if c.Policies.DLP.EntropyMin == 0 {
		c.Policies.DLP.EntropyMin = 4.5
	}
	if c.Policies.MCP.SchemaPinning == "" {
		c.Policies.MCP.SchemaPinning = c.Modules.MCPGateway
	}
	if c.Policies.MCP.DefaultTier == "" {
		c.Policies.MCP.DefaultTier = Tier1
	}
	if c.Policies.Budgets.ActionLimits.ErrorStreakCircuitBreaker == 0 {
		c.Policies.Budgets.ActionLimits.ErrorStreakCircuitBreaker = 4
	}
	for i := range c.Policies.MCP.Tools {
		rule := &c.Policies.MCP.Tools[i]
		if rule.HITL != nil {
			if rule.HITL.SyncWaitSec <= 0 {
				rule.HITL.SyncWaitSec = 45
			}
			if rule.HITL.TTLSec <= 0 {
				rule.HITL.TTLSec = 900
			}
			if rule.HITL.FailMode == "" {
				rule.HITL.FailMode = "closed"
			}
		}
		if rule.Dedup != nil && rule.Dedup.WindowSec <= 0 {
			rule.Dedup.WindowSec = 300
		}
	}
}

// Validate checks schema invariants and rejects unsafe or malformed policies.
func (c *Config) Validate() error {
	if c.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unsupported schema_version %q (expected %q)", c.SchemaVersion, SchemaVersionV1)
	}
	if !isValidMode(c.Modules.MCPGateway) {
		return fmt.Errorf("invalid modules.mcp_gateway mode %q (allowed: off, shadow, enforce)", c.Modules.MCPGateway)
	}
	if !isValidMode(c.Policies.MCP.SchemaPinning) {
		return fmt.Errorf("invalid policies.mcp.schema_pinning mode %q", c.Policies.MCP.SchemaPinning)
	}
	if !isValidTier(c.Policies.MCP.DefaultTier) {
		return fmt.Errorf("invalid policies.mcp.default_tier %q (allowed: tier_0, tier_1, tier_2)", c.Policies.MCP.DefaultTier)
	}
	if c.Policies.DLP.Mode != DLPBlock && c.Policies.DLP.Mode != DLPRedact {
		return fmt.Errorf("invalid policies.dlp.mode %q (allowed: block, redact)", c.Policies.DLP.Mode)
	}
	if c.Policies.Budgets.ActionLimits.ErrorStreakCircuitBreaker < 1 {
		return errors.New("policies.budgets.action_limits.error_streak_circuit_breaker must be >= 1")
	}

	for i, rule := range c.Policies.MCP.Tools {
		if strings.TrimSpace(rule.Match) == "" {
			return fmt.Errorf("policies.mcp.tools[%d].match must not be empty", i)
		}
		if !isValidTier(rule.Tier) {
			return fmt.Errorf("policies.mcp.tools[%d].tier %q is invalid", i, rule.Tier)
		}
		if rule.Tier == Tier2 && rule.HITL != nil && rule.HITL.FailMode != "closed" {
			return fmt.Errorf("policies.mcp.tools[%d].hitl.fail_mode must be \"closed\" for tier_2 (got %q)", i, rule.HITL.FailMode)
		}
	}
	return nil
}

// ResolveTool evaluates rules in declaration order and returns the first
// matching policy, or the default policy when no explicit rule matches.
func (c *Config) ResolveTool(toolName string) ResolvedToolPolicy {
	for i, rule := range c.Policies.MCP.Tools {
		if MatchPatternList(rule.Match, toolName) {
			res := ResolvedToolPolicy{
				RuleRef: fmt.Sprintf("policies.mcp.tools[%d]", i),
				Tier:    rule.Tier,
				HITL: HITLConfig{
					Channel:     "#secops-approvals",
					SyncWaitSec: 45,
					TTLSec:      900,
					FailMode:    "closed",
				},
			}
			if rule.Dedup != nil {
				res.Dedup = *rule.Dedup
			}
			if rule.HITL != nil {
				res.HITL = *rule.HITL
			}
			return res
		}
	}
	return ResolvedToolPolicy{
		RuleRef: "policies.mcp.default_tier",
		Tier:    c.Policies.MCP.DefaultTier,
		HITL: HITLConfig{
			Channel:     "#secops-approvals",
			SyncWaitSec: 45,
			TTLSec:      900,
			FailMode:    "closed",
		},
	}
}

// MatchPatternList checks if target matches any pipe-separated glob expression
// (for example, "postgres.execute_ddl|aws.delete_*").
func MatchPatternList(expr, target string) bool {
	for _, rawPattern := range strings.Split(expr, "|") {
		pat := strings.TrimSpace(rawPattern)
		if pat == "" {
			continue
		}
		if matchGlob(pat, target) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, target string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	// path.Match treats '/' specially; MCP tool names use '.' or '_' or ':'.
	// Normalize '/' if present so globs behave consistently across namespaces.
	ok, err := path.Match(pattern, target)
	if err == nil && ok {
		return true
	}
	// Fallback prefix/suffix match for double-wildcard patterns like "aws.**".
	if strings.HasSuffix(pattern, "**") {
		return strings.HasPrefix(target, strings.TrimSuffix(pattern, "**"))
	}
	return false
}

func isValidMode(m Mode) bool {
	return m == ModeOff || m == ModeShadow || m == ModeEnforce
}

func isValidTier(t Tier) bool {
	return t == Tier0 || t == Tier1 || t == Tier2
}
