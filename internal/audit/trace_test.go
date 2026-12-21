package audit

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriterAndShadowRiskReport(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := OpenFile(logPath)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}

	now := time.Now().UTC()
	entries := []TraceEnvelope{
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "postgres.query_readonly", Decision: DecisionAllow, Metadata: map[string]any{"latency_ms": 0.42}},
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "stripe.create_refund", Decision: DecisionDeduplicated, Metadata: map[string]any{"latency_ms": 0.65}},
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "postgres.execute_ddl", Decision: DecisionDeniedHITL, Metadata: map[string]any{"latency_ms": 1.15}},
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "github.create_comment", Decision: DecisionBlockedDLP, Metadata: map[string]any{"latency_ms": 1.30}},
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "evil.tool", Decision: DecisionBlockedPin, Metadata: map[string]any{"latency_ms": 0.25}},
		{OrgID: "acme", SessionID: "s1", Timestamp: now, Target: "broken.tool", Decision: DecisionBlockedLoop, Metadata: map[string]any{"latency_ms": 0.20}},
		// Old entry outside 7-day window should be excluded.
		{OrgID: "acme", SessionID: "s0", Timestamp: now.AddDate(0, 0, -30), Target: "old.tool", Decision: DecisionAllow},
	}

	for _, e := range entries {
		if err := w.Write(e); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rep, err := BuildReport(logPath, 7)
	if err != nil {
		t.Fatalf("BuildReport: %v", err)
	}
	if rep.TotalEvents != 6 {
		t.Fatalf("expected 6 events inside 7d window, got %d", rep.TotalEvents)
	}
	if rep.Tier2Intercepted != 1 || rep.Deduplicated != 1 || rep.DLPFindings != 1 || rep.SchemaDrifts != 1 || rep.CircuitTrips != 1 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}
	if rep.P95LatencyMs <= 0 {
		t.Fatalf("expected positive p95 latency, got %f", rep.P95LatencyMs)
	}

	var buf bytes.Buffer
	rep.RenderText(&buf)
	rendered := buf.String()
	if !strings.Contains(rendered, "Ironrail Shadow Risk Report") || !strings.Contains(rendered, "Secrets caught by DLP") {
		t.Fatalf("unexpected rendered report:\n%s", rendered)
	}
}
