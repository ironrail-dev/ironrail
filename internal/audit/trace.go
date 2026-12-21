// Package audit writes canonical TraceEnvelope v1 records (OpenTelemetry /
// OTLP-aligned) to a local append-only JSONL log and generates executive
// Shadow Risk Reports via `ironrail report`.
package audit

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Decision constants written into TraceEnvelope.Decision.
const (
	DecisionAllow         = "ALLOW"
	DecisionShadowObserve = "SHADOW_OBSERVE"
	DecisionPendingHITL   = "PENDING_HITL"
	DecisionApprovedHITL  = "APPROVED_HITL"
	DecisionDeniedHITL    = "DENIED_HITL"
	DecisionDeduplicated  = "DEDUPLICATED"
	DecisionBlockedDLP    = "BLOCKED_DLP"
	DecisionRedactedDLP   = "REDACTED_DLP"
	DecisionBlockedPin    = "BLOCKED_SCHEMA_DRIFT"
	DecisionBlockedLoop   = "BLOCKED_CIRCUIT_BREAKER"
	DecisionBlockedBudget = "BLOCKED_BUDGET"
)

// Actor identifies the human/service principal and agent harness behind a call.
type Actor struct {
	HumanID          string  `json:"human_id"`
	HumanEmail       string  `json:"human_email,omitempty"`
	AgentHarness     string  `json:"agent_harness"`
	ServiceAccountID *string `json:"service_account_id"`
}

// TraceEnvelope is Ironrail's immutable v1 audit schema shared across
// Phase 1 (MCP Gateway), Phase 2 (Code Guard), and Phase 3 (Auto-Heal).
type TraceEnvelope struct {
	EventID    string         `json:"event_id"`
	OrgID      string         `json:"org_id"`
	TraceID    string         `json:"trace_id"`
	SessionID  string         `json:"session_id"`
	Timestamp  time.Time      `json:"timestamp"`
	Actor      Actor          `json:"actor"`
	Module     string         `json:"module"`
	Mode       string         `json:"mode"`
	ActionType string         `json:"action_type"`
	Target     string         `json:"target"`
	Decision   string         `json:"decision"`
	PolicyRef  string         `json:"policy_ref"`
	CostUSD    float64        `json:"cost_usd"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// Writer appends TraceEnvelope records safely from concurrent goroutines.
type Writer struct {
	mu   sync.Mutex
	file *os.File
	out  io.Writer
}

// OpenFile opens (or creates) an append-only JSONL audit file with 0600 permissions.
func OpenFile(filePath string) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", filePath, err)
	}
	return &Writer{file: f, out: f}, nil
}

// NewWriter wraps an arbitrary io.Writer (useful for tests or stdout pipelines).
func NewWriter(w io.Writer) *Writer {
	return &Writer{out: w}
}

// Write serializes env as a single JSON line and flushes it atomically.
func (w *Writer) Write(env TraceEnvelope) error {
	if env.EventID == "" {
		env.EventID = NewID("evt_")
	}
	if env.Timestamp.IsZero() {
		env.Timestamp = time.Now().UTC()
	}
	line, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal trace envelope: %w", err)
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.out == nil {
		return nil
	}
	_, err = w.out.Write(line)
	return err
}

// Close closes the underlying file if opened via OpenFile.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		w.out = nil
		return err
	}
	return nil
}

// ReportSummary aggregates local JSONL traces into an executive Risk Report.
type ReportSummary struct {
	WindowDays       int            `json:"window_days"`
	GeneratedAt      time.Time      `json:"generated_at"`
	TotalEvents      int            `json:"total_events"`
	Tier2Intercepted int            `json:"tier_2_intercepted"`
	Deduplicated     int            `json:"deduplicated_retries"`
	DLPFindings      int            `json:"dlp_secret_findings"`
	SchemaDrifts     int            `json:"schema_drifts"`
	CircuitTrips     int            `json:"circuit_breaker_trips"`
	ShadowObserved   int            `json:"shadow_observed"`
	P95LatencyMs     float64        `json:"p95_latency_ms"`
	TopTargets       []TargetCount  `json:"top_targets"`
	ByDecision       map[string]int `json:"by_decision"`
}

// TargetCount pairs a tool name with its observed invocation count.
type TargetCount struct {
	Target string `json:"target"`
	Count  int    `json:"count"`
}

// BuildReport parses a JSONL audit log and aggregates events within the last
// windowDays (if windowDays <= 0, all events are included).
func BuildReport(filePath string, windowDays int) (*ReportSummary, error) {
	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ReportSummary{
				WindowDays:  windowDays,
				GeneratedAt: time.Now().UTC(),
				ByDecision:  map[string]int{},
			}, nil
		}
		return nil, fmt.Errorf("open audit log %q: %w", filePath, err)
	}
	defer f.Close()

	return BuildReportFromReader(f, windowDays)
}

// BuildReportFromReader aggregates TraceEnvelope JSONL lines from r.
func BuildReportFromReader(r io.Reader, windowDays int) (*ReportSummary, error) {
	summary := &ReportSummary{
		WindowDays:  windowDays,
		GeneratedAt: time.Now().UTC(),
		ByDecision:  make(map[string]int),
	}

	var cutoff time.Time
	if windowDays > 0 {
		cutoff = time.Now().UTC().AddDate(0, 0, -windowDays)
	}

	targetCounts := make(map[string]int)
	var latencies []float64

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var env TraceEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			continue
		}
		if !cutoff.IsZero() && env.Timestamp.Before(cutoff) {
			continue
		}
		summary.TotalEvents++
		summary.ByDecision[env.Decision]++
		if env.Target != "" {
			targetCounts[env.Target]++
		}

		switch env.Decision {
		case DecisionPendingHITL, DecisionApprovedHITL, DecisionDeniedHITL:
			summary.Tier2Intercepted++
		case DecisionDeduplicated:
			summary.Deduplicated++
		case DecisionBlockedDLP, DecisionRedactedDLP:
			summary.DLPFindings++
		case DecisionBlockedPin:
			summary.SchemaDrifts++
		case DecisionBlockedLoop, DecisionBlockedBudget:
			summary.CircuitTrips++
		case DecisionShadowObserve:
			summary.ShadowObserved++
			if tier, ok := env.Metadata["tier"].(string); ok && tier == "tier_2" {
				summary.Tier2Intercepted++
			}
			if dlpCount, ok := env.Metadata["dlp_findings"].(float64); ok && dlpCount > 0 {
				summary.DLPFindings++
			}
		}

		if lat, ok := env.Metadata["latency_ms"].(float64); ok {
			latencies = append(latencies, lat)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log: %w", err)
	}

	if len(latencies) > 0 {
		sort.Float64s(latencies)
		idx := int(float64(len(latencies)-1) * 0.95)
		summary.P95LatencyMs = latencies[idx]
	}

	targets := make([]TargetCount, 0, len(targetCounts))
	for k, v := range targetCounts {
		targets = append(targets, TargetCount{Target: k, Count: v})
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Count == targets[j].Count {
			return targets[i].Target < targets[j].Target
		}
		return targets[i].Count > targets[j].Count
	})
	if len(targets) > 10 {
		targets = targets[:10]
	}
	summary.TopTargets = targets

	return summary, nil
}

// RenderText formats a clean, NO_COLOR-safe terminal report.
func (s *ReportSummary) RenderText(w io.Writer) {
	_, _ = fmt.Fprintf(w, "Ironrail Shadow Risk Report (Window: %dd)\n", s.WindowDays)
	_, _ = fmt.Fprintf(w, "Generated: %s\n", s.GeneratedAt.Format(time.RFC3339))
	_, _ = fmt.Fprintf(w, "------------------------------------------------------------\n")
	_, _ = fmt.Fprintf(w, "Total audited MCP calls:      %d\n", s.TotalEvents)
	_, _ = fmt.Fprintf(w, "Tier-2 destructive calls:     %d\n", s.Tier2Intercepted)
	_, _ = fmt.Fprintf(w, "Duplicate mutations stopped:  %d\n", s.Deduplicated)
	_, _ = fmt.Fprintf(w, "Secrets caught by DLP (<2ms): %d\n", s.DLPFindings)
	_, _ = fmt.Fprintf(w, "Schema rug-pull drifts:       %d\n", s.SchemaDrifts)
	_, _ = fmt.Fprintf(w, "Loop / budget breaker trips:  %d\n", s.CircuitTrips)
	_, _ = fmt.Fprintf(w, "Proxy overhead p95:           %.2f ms\n", s.P95LatencyMs)
	if len(s.TopTargets) > 0 {
		_, _ = fmt.Fprintf(w, "\nTop MCP Tool Targets:\n")
		for _, t := range s.TopTargets {
			_, _ = fmt.Fprintf(w, "  %-38s %d calls\n", t.Target, t.Count)
		}
	}
}

// NewID generates a random prefixed trace/event/session identifier.
func NewID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}
