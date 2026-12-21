package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalTTYApproverApproveAndDeny(t *testing.T) {
	req := Request{
		ApprovalID: "apr_TEST01",
		Actor:      "local:alice",
		ToolName:   "postgres.execute_ddl",
		Args:       map[string]any{"sql": "DROP TABLE temp_cache"},
		ArgsSHA256: "abcdef1234567890abcdef1234567890",
		RuleRef:    "policies.mcp.tools[2]",
		SyncWait:   2 * time.Second,
		TTL:        5 * time.Minute,
	}

	var out bytes.Buffer
	approveTTY := &LocalTTYApprover{
		In:       strings.NewReader("y\n"),
		Out:      &out,
		ActorTag: "alice@acme.io",
	}
	dec, err := approveTTY.RequestApproval(context.Background(), req)
	if err != nil {
		t.Fatalf("approve RequestApproval: %v", err)
	}
	if dec.Status != StatusApproved || dec.GrantToken == "" || dec.Approver != "alice@acme.io" {
		t.Fatalf("unexpected approve decision: %+v", dec)
	}

	denyTTY := &LocalTTYApprover{
		In:  strings.NewReader("n\n"),
		Out: &bytes.Buffer{},
	}
	dec, err = denyTTY.RequestApproval(context.Background(), req)
	if err != nil || dec.Status != StatusDenied {
		t.Fatalf("expected StatusDenied, got %+v err=%v", dec, err)
	}
}

func TestLocalTTYApproverTimeoutNeverDeadlocks(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	req := Request{
		ApprovalID: "apr_TIMEOUT1",
		Actor:      "local:alice",
		ToolName:   "postgres.execute_ddl",
		Args:       map[string]any{"sql": "DROP TABLE invoices"},
		ArgsSHA256: "abcdef1234567890abcdef1234567890",
		RuleRef:    "policies.mcp.tools[2]",
		SyncWait:   40 * time.Millisecond,
	}

	tty := &LocalTTYApprover{
		In:  pr,
		Out: &bytes.Buffer{},
	}
	start := time.Now()
	dec, err := tty.RequestApproval(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil || dec.Status != StatusExpired {
		t.Fatalf("expected StatusExpired on timeout, got %+v err=%v", dec, err)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout took too long (%v); possible close deadlock", elapsed)
	}
}

func TestStoreSingleUseAndDigestBinding(t *testing.T) {
	store := NewStore()
	now := time.Now().UTC()
	req := Request{
		ApprovalID: "apr_PARK01",
		ToolName:   "postgres.execute_ddl",
		ArgsSHA256: "sha256_expected_digest",
	}
	dec := Decision{
		ApprovalID: req.ApprovalID,
		Status:     StatusPending,
		ExpiresAt:  now.Add(10 * time.Minute),
	}
	raw := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	store.Park(req, dec, raw)

	// Pending returns StatusPending without error.
	_, _, st, err := store.ConsumeApproved(req.ApprovalID, req.ArgsSHA256, now)
	if err != nil || st != StatusPending {
		t.Fatalf("expected pending, got st=%s err=%v", st, err)
	}

	// Resolve approved.
	if err := store.Resolve(req.ApprovalID, StatusApproved, "secops@acme.io", "approved"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	// Tampered args digest must be blocked.
	if _, _, st, err := store.ConsumeApproved(req.ApprovalID, "sha256_tampered", now); err == nil || st != StatusDenied {
		t.Fatalf("expected tamper rejection, got st=%s err=%v", st, err)
	}

	// Valid digest succeeds once.
	gotReq, gotRaw, st, err := store.ConsumeApproved(req.ApprovalID, req.ArgsSHA256, now)
	if err != nil || st != StatusApproved || gotReq.ToolName != req.ToolName || string(gotRaw) != string(raw) {
		t.Fatalf("expected single-use consumption success, got st=%s err=%v", st, err)
	}

	// Second consumption fails (single-use invariant).
	if _, _, st, err := store.ConsumeApproved(req.ApprovalID, req.ArgsSHA256, now); err == nil || st != StatusConsumed {
		t.Fatalf("expected StatusConsumed on replay, got st=%s err=%v", st, err)
	}
}

func TestSlackWebhookNotifierPostsBlockKitAndDelegates(t *testing.T) {
	var received map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode webhook body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	notifier := &SlackWebhookNotifier{
		WebhookURL: srv.URL,
		HTTPClient: srv.Client(),
		Next: &LocalTTYApprover{
			In:  strings.NewReader("y\n"),
			Out: &bytes.Buffer{},
		},
	}
	dec, err := notifier.RequestApproval(context.Background(), Request{
		ApprovalID: "apr_SLACK1",
		Actor:      "dev@acme.io",
		ToolName:   "aws.delete_s3",
		Args:       map[string]any{"bucket": "prod-backups"},
		ArgsSHA256: "1234567890abcdef1234567890abcdef",
		RuleRef:    "policies.mcp.tools[2]",
	})
	if err != nil || dec.Status != StatusApproved {
		t.Fatalf("expected approved via Next, got %+v err=%v", dec, err)
	}
	if _, ok := received["blocks"]; !ok {
		t.Fatalf("expected Slack Block Kit blocks field, got: %+v", received)
	}
}
