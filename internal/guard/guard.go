// Package guard implements Contour A runtime guardrails for the Ironrail edge
// proxy: sliding-window mutation deduplication (key_args canonical SHA-256),
// error-streak loop circuit breakers, and session/minute action velocity caps.
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ironrail-dev/ironrail/internal/config"
)

// DedupStatus models the transactional state of a mutating tool invocation.
type DedupStatus string

const (
	StatusNew            DedupStatus = "NEW"
	StatusInFlight       DedupStatus = "IN_FLIGHT"
	StatusCompleted      DedupStatus = "COMPLETED"
	StatusUnknownOutcome DedupStatus = "UNKNOWN_OUTCOME"
)

type dedupEntry struct {
	status       DedupStatus
	leaseExpires time.Time
	ttlExpires   time.Time
	response     json.RawMessage
}

// Guard coordinates thread-safe local session deduplication, loop detection,
// and action-rate budgets with zero external dependencies.
type Guard struct {
	mu           sync.Mutex
	nowFn        func() time.Time
	limits       config.ActionLimits
	orgID        string
	actorID      string
	sessionID    string
	dedup        map[string]*dedupEntry
	errorStreaks map[string]int
	totalCalls   int
	totalMuts    int
	mutWindow    []time.Time
}

// New creates a Guard bound to a single org/actor/session scope.
func New(orgID, actorID, sessionID string, limits config.ActionLimits) *Guard {
	return &Guard{
		nowFn:        func() time.Time { return time.Now().UTC() },
		limits:       limits,
		orgID:        orgID,
		actorID:      actorID,
		sessionID:    sessionID,
		dedup:        make(map[string]*dedupEntry),
		errorStreaks: make(map[string]int),
	}
}

// SetClock overrides the internal clock for deterministic unit testing.
func (g *Guard) SetClock(fn func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nowFn = fn
}

// CheckActionBudget verifies Contour A session call counts, mutation velocity,
// and error-streak circuit breakers before forwarding a tool invocation.
func (g *Guard) CheckActionBudget(toolName string, tier config.Tier) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.nowFn()
	if g.limits.ErrorStreakCircuitBreaker > 0 && g.errorStreaks[toolName] >= g.limits.ErrorStreakCircuitBreaker {
		return fmt.Errorf("circuit breaker OPEN for %q: %d consecutive errors reached threshold (%d)",
			toolName, g.errorStreaks[toolName], g.limits.ErrorStreakCircuitBreaker)
	}

	if g.limits.MaxToolCallsPerSession > 0 && g.totalCalls >= g.limits.MaxToolCallsPerSession {
		return fmt.Errorf("session tool-call budget exceeded (%d/%d)", g.totalCalls, g.limits.MaxToolCallsPerSession)
	}

	if tier == config.Tier1 || tier == config.Tier2 {
		if g.limits.MaxMutationsPerSession > 0 && g.totalMuts >= g.limits.MaxMutationsPerSession {
			return fmt.Errorf("session mutation budget exceeded (%d/%d)", g.totalMuts, g.limits.MaxMutationsPerSession)
		}
		if g.limits.MaxMutationsPerMinute > 0 {
			cutoff := now.Add(-1 * time.Minute)
			kept := g.mutWindow[:0]
			for _, ts := range g.mutWindow {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			g.mutWindow = kept
			if len(g.mutWindow) >= g.limits.MaxMutationsPerMinute {
				return fmt.Errorf("mutation velocity cap exceeded (%d/min limit)", g.limits.MaxMutationsPerMinute)
			}
		}
	}

	return nil
}

// RecordCall increments Contour A counters when a call is admitted to execution.
func (g *Guard) RecordCall(tier config.Tier) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.totalCalls++
	if tier == config.Tier1 || tier == config.Tier2 {
		g.totalMuts++
		g.mutWindow = append(g.mutWindow, g.nowFn())
	}
}

// RecordToolOutcome updates the per-tool error streak for the Loop Circuit Breaker.
func (g *Guard) RecordToolOutcome(toolName string, isError bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if isError {
		g.errorStreaks[toolName]++
	} else {
		g.errorStreaks[toolName] = 0
	}
}

// DedupKey computes SHA256(org_id + actor_id + session_id + tool_name + canonical_json(key_args)).
// When keyArgs is non-empty, only those argument keys participate in the hash,
// ignoring volatile fields like free-text "reason" or retry timestamps.
func (g *Guard) DedupKey(toolName string, args map[string]any, keyArgs []string) (string, error) {
	payload := args
	if len(keyArgs) > 0 {
		filtered := make(map[string]any, len(keyArgs))
		for _, k := range keyArgs {
			if v, ok := args[k]; ok {
				filtered[k] = v
			}
		}
		payload = filtered
	}
	canon, err := CanonicalJSON(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(g.orgID))
	h.Write([]byte{0})
	h.Write([]byte(g.actorID))
	h.Write([]byte{0})
	h.Write([]byte(g.sessionID))
	h.Write([]byte{0})
	h.Write([]byte(toolName))
	h.Write([]byte{0})
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// AcquireDedup atomically checks and reserves a sliding-window mutation lease.
// Returns StatusNew when the caller should execute the upstream tool,
// StatusCompleted with the cached response when deduplicated,
// StatusInFlight when an identical mutation is currently executing, or
// StatusUnknownOutcome (fail-closed) when a prior in-flight lease expired.
func (g *Guard) AcquireDedup(key string, window time.Duration, lease time.Duration) (DedupStatus, json.RawMessage) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.nowFn()
	if lease <= 0 {
		lease = 60 * time.Second
	}
	if window <= 0 {
		window = 5 * time.Minute
	}

	if existing, ok := g.dedup[key]; ok {
		switch existing.status {
		case StatusCompleted:
			if now.Before(existing.ttlExpires) {
				return StatusCompleted, existing.response
			}
			delete(g.dedup, key)
		case StatusInFlight:
			if now.Before(existing.leaseExpires) {
				return StatusInFlight, nil
			}
			existing.status = StatusUnknownOutcome
			return StatusUnknownOutcome, nil
		case StatusUnknownOutcome:
			if now.Before(existing.ttlExpires) {
				return StatusUnknownOutcome, nil
			}
			delete(g.dedup, key)
		}
	}

	g.dedup[key] = &dedupEntry{
		status:       StatusInFlight,
		leaseExpires: now.Add(lease),
		ttlExpires:   now.Add(window),
	}
	return StatusNew, nil
}

// CompleteDedup marks an in-flight mutation as COMPLETED and caches its response
// for the remainder of the sliding window.
func (g *Guard) CompleteDedup(key string, response json.RawMessage, window time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if window <= 0 {
		window = 5 * time.Minute
	}
	cp := make(json.RawMessage, len(response))
	copy(cp, response)
	g.dedup[key] = &dedupEntry{
		status:     StatusCompleted,
		ttlExpires: g.nowFn().Add(window),
		response:   cp,
	}
}

// ReleaseDedupOnError removes an IN_FLIGHT lock if the upstream tool returned an
// explicit error so the agent may retry safely (subject to the Loop Breaker).
func (g *Guard) ReleaseDedupOnError(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if existing, ok := g.dedup[key]; ok && existing.status == StatusInFlight {
		delete(g.dedup, key)
	}
}

// CanonicalJSON marshals v into deterministic compact JSON (Go sorts map keys
// lexicographically across all nested maps).
func CanonicalJSON(v any) ([]byte, error) {
	if v == nil {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical json marshal: %w", err)
	}
	return b, nil
}

// ArgsDigest computes SHA256(toolName + canonical_args) used for cryptographic
// grant-token binding in HITL approvals.
func ArgsDigest(toolName string, args map[string]any) (string, error) {
	canon, err := CanonicalJSON(args)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(toolName))
	h.Write([]byte{0})
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}
