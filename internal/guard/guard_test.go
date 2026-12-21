package guard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ironrail-dev/ironrail/internal/config"
)

func TestDedupKeyIgnoresVolatileArgs(t *testing.T) {
	g := New("acme", "alice", "sess_1", config.ActionLimits{})

	k1, err := g.DedupKey("stripe.create_refund", map[string]any{
		"charge_id": "ch_123",
		"amount":    5000,
		"reason":    "customer requested refund attempt 1",
	}, []string{"charge_id", "amount"})
	if err != nil {
		t.Fatalf("DedupKey 1: %v", err)
	}

	k2, err := g.DedupKey("stripe.create_refund", map[string]any{
		"amount":    5000,
		"charge_id": "ch_123",
		"reason":    "retry after timeout with completely different reason",
	}, []string{"charge_id", "amount"})
	if err != nil {
		t.Fatalf("DedupKey 2: %v", err)
	}

	if k1 != k2 {
		t.Fatalf("expected identical dedup keys for same key_args, got %s vs %s", k1, k2)
	}

	k3, _ := g.DedupKey("stripe.create_refund", map[string]any{
		"charge_id": "ch_123",
		"amount":    9999,
	}, []string{"charge_id", "amount"})
	if k1 == k3 {
		t.Fatal("expected different dedup key when amount changes")
	}
}

func TestDedupLifecycleAndUnknownOutcomeFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	g := New("acme", "alice", "sess_1", config.ActionLimits{})
	g.SetClock(func() time.Time { return now })

	key := "refund_key_1"
	st, _ := g.AcquireDedup(key, 5*time.Minute, 60*time.Second)
	if st != StatusNew {
		t.Fatalf("expected StatusNew, got %s", st)
	}

	// Concurrent retry while in-flight must be rejected.
	st, _ = g.AcquireDedup(key, 5*time.Minute, 60*time.Second)
	if st != StatusInFlight {
		t.Fatalf("expected StatusInFlight, got %s", st)
	}

	// Complete and verify cached receipt returned during window.
	receipt := json.RawMessage(`{"refund_id":"re_001"}`)
	g.CompleteDedup(key, receipt, 5*time.Minute)

	st, cached := g.AcquireDedup(key, 5*time.Minute, 60*time.Second)
	if st != StatusCompleted || string(cached) != string(receipt) {
		t.Fatalf("expected StatusCompleted with receipt, got %s / %s", st, string(cached))
	}

	// Advance past sliding window -> allowed as NEW again.
	now = now.Add(6 * time.Minute)
	st, _ = g.AcquireDedup(key, 5*time.Minute, 60*time.Second)
	if st != StatusNew {
		t.Fatalf("expected StatusNew after window expiry, got %s", st)
	}

	// Advance past lease without CompleteDedup -> UNKNOWN_OUTCOME fail-closed.
	now = now.Add(65 * time.Second)
	st, _ = g.AcquireDedup(key, 5*time.Minute, 60*time.Second)
	if st != StatusUnknownOutcome {
		t.Fatalf("expected StatusUnknownOutcome on lease expiry, got %s", st)
	}
}

func TestLoopCircuitBreakerAndVelocityCaps(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	g := New("acme", "alice", "sess_1", config.ActionLimits{
		MaxToolCallsPerSession:    10,
		MaxMutationsPerMinute:     2,
		MaxMutationsPerSession:    5,
		ErrorStreakCircuitBreaker: 4,
	})
	g.SetClock(func() time.Time { return now })

	// 4 consecutive errors trip circuit breaker.
	for i := 0; i < 4; i++ {
		g.RecordToolOutcome("broken.tool", true)
	}
	err := g.CheckActionBudget("broken.tool", config.Tier0)
	if err == nil || !strings.Contains(err.Error(), "circuit breaker OPEN") {
		t.Fatalf("expected circuit breaker error, got %v", err)
	}

	// A success resets the streak.
	g.RecordToolOutcome("broken.tool", false)
	if err := g.CheckActionBudget("broken.tool", config.Tier0); err != nil {
		t.Fatalf("expected reset circuit breaker, got %v", err)
	}

	// Mutation velocity cap (2/min).
	g.RecordCall(config.Tier1)
	g.RecordCall(config.Tier1)
	err = g.CheckActionBudget("stripe.create_refund", config.Tier1)
	if err == nil || !strings.Contains(err.Error(), "mutation velocity cap") {
		t.Fatalf("expected velocity cap error, got %v", err)
	}

	// After 61 seconds, velocity window slides open.
	now = now.Add(61 * time.Second)
	if err := g.CheckActionBudget("stripe.create_refund", config.Tier1); err != nil {
		t.Fatalf("expected velocity window to recover, got %v", err)
	}
}
