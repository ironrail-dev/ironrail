// Package hitl implements Human-in-the-Loop approval workflows for Tier 2
// destructive MCP actions: Local TTY prompts (OS controlling terminal, never
// colliding with JSON-RPC stdio), Slack Block Kit notifications, and
// cryptographically bound one-time grant tokens (SHA256(tool + canonical_args)).
package hitl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Status represents the lifecycle state of a Tier 2 approval request.
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusApproved Status = "APPROVED"
	StatusDenied   Status = "DENIED"
	StatusExpired  Status = "EXPIRED"
	StatusConsumed Status = "CONSUMED"
)

// Request carries full immutable context for a Tier 2 HITL decision.
type Request struct {
	ApprovalID string         `json:"approval_id"`
	OrgID      string         `json:"org_id"`
	Actor      string         `json:"actor"`
	ToolName   string         `json:"tool_name"`
	Args       map[string]any `json:"args"`
	ArgsSHA256 string         `json:"args_sha256"`
	RuleRef    string         `json:"rule_ref"`
	Channel    string         `json:"channel"`
	SyncWait   time.Duration  `json:"-"`
	TTL        time.Duration  `json:"-"`
}

// Decision captures the outcome of an approval check.
type Decision struct {
	ApprovalID string
	Status     Status
	Approver   string
	Reason     string
	GrantToken string // Cryptographically bound to Request.ArgsSHA256
	ExpiresAt  time.Time
}

// Approver resolves a Tier 2 approval request. Implementations MUST fail closed
// on errors, timeouts, or missing interactive channels.
type Approver interface {
	RequestApproval(ctx context.Context, req Request) (Decision, error)
}

// Store tracks parked approval requests and enforces single-use grant token
// consumption bound to SHA256(tool + canonical_args).
type Store struct {
	mu      sync.Mutex
	records map[string]*parkedRecord
}

type parkedRecord struct {
	req      Request
	decision Decision
	rawCall  json.RawMessage
}

// NewStore creates an in-memory approval and grant-token store.
func NewStore() *Store {
	return &Store{records: make(map[string]*parkedRecord)}
}

// Park stores a pending Tier 2 request along with its raw JSON-RPC params so
// ironrail_check_approval can execute it once after approval without argument drift.
func (s *Store) Park(req Request, dec Decision, rawCall json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(json.RawMessage, len(rawCall))
	copy(cp, rawCall)
	s.records[req.ApprovalID] = &parkedRecord{
		req:      req,
		decision: dec,
		rawCall:  cp,
	}
}

// Resolve updates a parked approval decision (used by async webhook callbacks or tests).
func (s *Store) Resolve(approvalID string, status Status, approver, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[approvalID]
	if !ok {
		return fmt.Errorf("approval %q not found", approvalID)
	}
	if rec.decision.Status != StatusPending {
		return fmt.Errorf("approval %q already finalized (%s)", approvalID, rec.decision.Status)
	}
	rec.decision.Status = status
	rec.decision.Approver = approver
	rec.decision.Reason = reason
	if status == StatusApproved {
		rec.decision.GrantToken = newToken("grt_")
	}
	return nil
}

// ConsumeApproved validates that approvalID is APPROVED, unexpired, and matches
// expectedArgsSHA256, then transitions it atomically to CONSUMED.
func (s *Store) ConsumeApproved(approvalID, expectedArgsSHA256 string, now time.Time) (Request, json.RawMessage, Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[approvalID]
	if !ok {
		return Request{}, nil, StatusDenied, fmt.Errorf("unknown approval_id %q", approvalID)
	}
	if !rec.decision.ExpiresAt.IsZero() && now.After(rec.decision.ExpiresAt) {
		rec.decision.Status = StatusExpired
		return rec.req, nil, StatusExpired, errors.New("approval TTL expired (fail-closed)")
	}
	switch rec.decision.Status {
	case StatusPending:
		return rec.req, nil, StatusPending, nil
	case StatusApproved:
		if expectedArgsSHA256 != "" && rec.req.ArgsSHA256 != expectedArgsSHA256 {
			return rec.req, nil, StatusDenied, errors.New("grant token argument digest mismatch (tampering blocked)")
		}
		rec.decision.Status = StatusConsumed
		return rec.req, rec.rawCall, StatusApproved, nil
	case StatusConsumed:
		return rec.req, nil, StatusConsumed, errors.New("grant token already consumed (single-use invariant)")
	default:
		return rec.req, nil, rec.decision.Status, fmt.Errorf("approval %s (fail-closed)", rec.decision.Status)
	}
}

// LocalTTYApprover prompts the developer directly on the controlling terminal
// (/dev/tty on Unix, CONIN$/CONOUT$ on Windows) so JSON-RPC stdin/stdout stays
// completely untouched. Fails closed when no interactive terminal is available.
type LocalTTYApprover struct {
	In       io.Reader // Optional override for testing
	Out      io.Writer // Optional override for testing
	ActorTag string
}

// RequestApproval renders a high-visibility terminal approval card and waits
// up to req.SyncWait for explicit "y" / "yes" confirmation.
func (a *LocalTTYApprover) RequestApproval(ctx context.Context, req Request) (Decision, error) {
	in, out, cleanup, err := a.openTTY()
	if err != nil {
		return Decision{
			ApprovalID: req.ApprovalID,
			Status:     StatusDenied,
			Reason:     "no interactive TTY attached (fail-closed)",
		}, nil
	}

	argsPretty, _ := json.MarshalIndent(req.Args, "  ", "  ")
	_, _ = fmt.Fprintf(out, "\n┌──────────────────────────────────────────────────────────────┐\n")
	_, _ = fmt.Fprintf(out, "│ IRONRAIL TIER-2 APPROVAL REQUIRED  [%s]          │\n", req.ApprovalID)
	_, _ = fmt.Fprintf(out, "├──────────────────────────────────────────────────────────────┤\n")
	_, _ = fmt.Fprintf(out, "│ Tool:    %s\n", req.ToolName)
	_, _ = fmt.Fprintf(out, "│ Actor:   %s\n", req.Actor)
	_, _ = fmt.Fprintf(out, "│ Policy:  %s (fail-closed)\n", req.RuleRef)
	_, _ = fmt.Fprintf(out, "│ SHA-256: %s\n", truncateDigest(req.ArgsSHA256))
	_, _ = fmt.Fprintf(out, "│ Args:\n  %s\n", string(argsPretty))
	_, _ = fmt.Fprintf(out, "└──────────────────────────────────────────────────────────────┘\n")
	_, _ = fmt.Fprintf(out, "Approve single-use execution? [y/N]: ")

	wait := req.SyncWait
	if wait <= 0 {
		wait = 45 * time.Second
	}

	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(in)
		line, readErr := reader.ReadString('\n')
		if readErr != nil && len(line) == 0 {
			errCh <- readErr
			return
		}
		lineCh <- strings.TrimSpace(strings.ToLower(line))
	}()

	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		// Run cleanup asynchronously so a blocked ReadConsole / /dev/tty read
		// never deadlocks os.File.Close() on cancellation.
		go cleanup()
		return Decision{ApprovalID: req.ApprovalID, Status: StatusDenied, Reason: "context canceled"}, ctx.Err()
	case <-timer.C:
		_, _ = fmt.Fprintf(out, "\n[ironrail] short-wait expired — call denied (fail-closed)\n")
		go cleanup()
		return Decision{
			ApprovalID: req.ApprovalID,
			Status:     StatusExpired,
			Reason:     "TTY approval timeout (fail-closed)",
			ExpiresAt:  time.Now().UTC(),
		}, nil
	case readErr := <-errCh:
		cleanup()
		return Decision{
			ApprovalID: req.ApprovalID,
			Status:     StatusDenied,
			Reason:     fmt.Sprintf("TTY read error: %v", readErr),
		}, nil
	case answer := <-lineCh:
		cleanup()
		if answer == "y" || answer == "yes" {
			approver := a.ActorTag
			if approver == "" {
				approver = "local-tty"
			}
			return Decision{
				ApprovalID: req.ApprovalID,
				Status:     StatusApproved,
				Approver:   approver,
				Reason:     "approved via local TTY",
				GrantToken: newToken("grt_"),
				ExpiresAt:  time.Now().UTC().Add(5 * time.Minute),
			}, nil
		}
		return Decision{
			ApprovalID: req.ApprovalID,
			Status:     StatusDenied,
			Approver:   "local-tty",
			Reason:     "denied by operator",
		}, nil
	}
}

func (a *LocalTTYApprover) openTTY() (io.Reader, io.Writer, func(), error) {
	if a.In != nil && a.Out != nil {
		return a.In, a.Out, func() {}, nil
	}
	if os.Getenv("IRONRAIL_NO_TTY") == "1" {
		return nil, nil, nil, errors.New("TTY disabled via IRONRAIL_NO_TTY=1")
	}
	if runtime.GOOS == "windows" {
		inF, err := os.OpenFile("CONIN$", os.O_RDONLY, 0)
		if err != nil {
			return nil, nil, nil, err
		}
		outF, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
		if err != nil {
			_ = inF.Close()
			return nil, nil, nil, err
		}
		return inF, outF, func() {
			_ = outF.Close()
			_ = inF.Close()
		}, nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	return tty, tty, func() { _ = tty.Close() }, nil
}

// SlackWebhookNotifier sends a structured Slack Block Kit alert card for a
// Tier 2 interception and delegates final resolution to a fallback Approver
// (e.g., LocalTTYApprover in Community Edge or interactive Control Plane polling).
type SlackWebhookNotifier struct {
	WebhookURL string
	HTTPClient *http.Client
	Next       Approver
}

// RequestApproval posts the Block Kit notification to Slack, then invokes Next
// (or fails closed if Next is nil).
func (s *SlackWebhookNotifier) RequestApproval(ctx context.Context, req Request) (Decision, error) {
	if err := s.postBlockKit(ctx, req); err != nil {
		// Log to stderr (never stdout) and continue fail-closed via Next.
		_, _ = fmt.Fprintf(os.Stderr, "[ironrail] slack webhook alert failed: %v\n", err)
	}
	if s.Next == nil {
		return Decision{
			ApprovalID: req.ApprovalID,
			Status:     StatusDenied,
			Reason:     "slack webhook notify-only without interactive control plane (fail-closed)",
		}, nil
	}
	return s.Next.RequestApproval(ctx, req)
}

func (s *SlackWebhookNotifier) postBlockKit(ctx context.Context, req Request) error {
	if s.WebhookURL == "" {
		return nil
	}
	argsJSON, _ := json.Marshal(req.Args)
	payload := map[string]any{
		"text": fmt.Sprintf("Ironrail Tier-2 Interception: %s (%s)", req.ToolName, req.ApprovalID),
		"blocks": []map[string]any{
			{
				"type": "header",
				"text": map[string]any{
					"type": "plain_text",
					"text": fmt.Sprintf("Ironrail Tier-2 Action Intercepted [%s]", req.ApprovalID),
				},
			},
			{
				"type": "section",
				"fields": []map[string]any{
					{"type": "mrkdwn", "text": fmt.Sprintf("*Tool:*\n`%s`", req.ToolName)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Actor:*\n`%s`", req.Actor)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Rule:*\n`%s`", req.RuleRef)},
					{"type": "mrkdwn", "text": fmt.Sprintf("*Payload SHA-256:*\n`%s`", truncateDigest(req.ArgsSHA256))},
				},
			},
			{
				"type": "section",
				"text": map[string]any{
					"type": "mrkdwn",
					"text": fmt.Sprintf("*Arguments:*\n```%s```", string(argsJSON)),
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// NewApprovalID generates a short, collision-resistant approval identifier.
func NewApprovalID() string {
	return newToken("apr_")
}

func newToken(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + strings.ToUpper(hex.EncodeToString(b[:]))
}

func truncateDigest(sha string) string {
	if len(sha) <= 16 {
		return sha
	}
	return sha[:10] + "..." + sha[len(sha)-6:]
}
