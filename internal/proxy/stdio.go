// Package proxy implements Ironrail's deterministic MCP JSON-RPC 2.0 stdio
// gateway. It sits transparently between any MCP client (Claude Code, Cursor,
// Codex, SDK agents) and an upstream MCP server process.
package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/ironrail-dev/ironrail/internal/audit"
	"github.com/ironrail-dev/ironrail/internal/config"
	"github.com/ironrail-dev/ironrail/internal/dlp"
	"github.com/ironrail-dev/ironrail/internal/guard"
	"github.com/ironrail-dev/ironrail/internal/hitl"
	"github.com/ironrail-dev/ironrail/internal/schema"
)

const (
	// VirtualCheckApprovalTool is injected into tools/list so agents can resume
	// gracefully parked Tier-2 requests without hitting MCP client timeouts.
	VirtualCheckApprovalTool = "ironrail_check_approval"

	jsonRPCBlockedCode = -32001
)

// RPCMessage models a generic JSON-RPC 2.0 request, notification, or response.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError models a JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type pendingUpstream struct {
	method   string
	toolName string
	dedupKey string
	dedupWin time.Duration
	tier     config.Tier
	started  time.Time
	policy   config.ResolvedToolPolicy
}

// Options configures a StdioProxy instance.
type Options struct {
	Config        *config.Config
	ActorID       string
	ActorEmail    string
	AgentHarness  string
	SessionID     string
	PinStore      *schema.PinStore
	Approver      hitl.Approver
	AuditWriter   *audit.Writer
	ApprovalStore *hitl.Store
}

// StdioProxy mediates bidirectional newline-delimited JSON-RPC 2.0 frames.
type StdioProxy struct {
	cfg           *config.Config
	actor         audit.Actor
	sessionID     string
	dlpScanner    *dlp.Scanner
	pinStore      *schema.PinStore
	guard         *guard.Guard
	approver      hitl.Approver
	approvalStore *hitl.Store
	auditWriter   *audit.Writer

	mu           sync.Mutex
	inFlight     map[string]pendingUpstream
	driftedTools map[string]schema.DriftEvent
}

// NewStdioProxy builds a fully wired deterministic MCP proxy.
func NewStdioProxy(opts Options) (*StdioProxy, error) {
	if opts.Config == nil {
		opts.Config = config.DefaultConfig()
	}
	scanner, err := dlp.NewScanner(opts.Config.Policies.DLP.EntropyMin, opts.Config.Policies.DLP.AllowlistRegex)
	if err != nil {
		return nil, err
	}
	pinStore := opts.PinStore
	if pinStore == nil {
		pinStore, err = schema.OpenPinStore("")
		if err != nil {
			return nil, err
		}
	}
	approver := opts.Approver
	if approver == nil {
		approver = &hitl.LocalTTYApprover{}
	}
	approvalStore := opts.ApprovalStore
	if approvalStore == nil {
		approvalStore = hitl.NewStore()
	}
	sessionID := opts.SessionID
	if sessionID == "" {
		sessionID = audit.NewID("sess_")
	}
	actorID := opts.ActorID
	if actorID == "" {
		actorID = currentOSUser()
	}
	harness := opts.AgentHarness
	if harness == "" {
		harness = "mcp-stdio-client"
	}

	g := guard.New(opts.Config.Org, actorID, sessionID, opts.Config.Policies.Budgets.ActionLimits)

	return &StdioProxy{
		cfg: opts.Config,
		actor: audit.Actor{
			HumanID:      actorID,
			HumanEmail:   opts.ActorEmail,
			AgentHarness: harness,
		},
		sessionID:     sessionID,
		dlpScanner:    scanner,
		pinStore:      pinStore,
		guard:         g,
		approver:      approver,
		approvalStore: approvalStore,
		auditWriter:   opts.AuditWriter,
		inFlight:      make(map[string]pendingUpstream),
		driftedTools:  make(map[string]schema.DriftEvent),
	}, nil
}

// RunCommand spawns the target upstream MCP server command and proxies clientIn/clientOut.
func (p *StdioProxy) RunCommand(ctx context.Context, clientIn io.Reader, clientOut io.Writer, cmdName string, cmdArgs ...string) error {
	cmd := exec.CommandContext(ctx, cmdName, cmdArgs...)
	cmd.Stderr = os.Stderr

	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("upstream stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream MCP command %q: %w", cmdName, err)
	}

	proxyErr := p.ServeStreams(ctx, clientIn, clientOut, upOut, upIn)
	_ = upIn.Close()
	waitErr := cmd.Wait()
	if proxyErr != nil && !errors.Is(proxyErr, io.EOF) {
		return proxyErr
	}
	if waitErr != nil && ctx.Err() == nil {
		return fmt.Errorf("upstream MCP process exited: %w", waitErr)
	}
	return nil
}

// ServeStreams runs the bidirectional proxy loop over arbitrary reader/writer
// streams, enabling fast in-memory end-to-end testing without spawning OS processes.
func (p *StdioProxy) ServeStreams(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	upstreamOut io.Reader,
	upstreamIn io.Writer,
) error {
	var clientOutMu sync.Mutex
	var upInMu sync.Mutex

	writeClient := func(raw []byte) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		if _, err := clientOut.Write(raw); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte("\n"))
		return err
	}

	writeUpstream := func(raw []byte) error {
		upInMu.Lock()
		defer upInMu.Unlock()
		if _, err := upstreamIn.Write(raw); err != nil {
			return err
		}
		_, err := upstreamIn.Write([]byte("\n"))
		return err
	}

	upDone := make(chan error, 1)
	clientDone := make(chan error, 1)

	// Upstream -> Client pump (intercepts tools/list for schema pinning + records outcomes).
	go func() {
		sc := bufio.NewScanner(upstreamOut)
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			raw := bytesCopy(sc.Bytes())
			outBytes, err := p.handleUpstreamMessage(raw)
			if err != nil {
				upDone <- err
				return
			}
			if len(outBytes) > 0 {
				if err := writeClient(outBytes); err != nil {
					upDone <- err
					return
				}
			}
		}
		if err := sc.Err(); err != nil {
			upDone <- err
			return
		}
		upDone <- io.EOF
	}()

	// Client -> Upstream pump (enforces DLP, schema pin, loop breaker, dedup, HITL).
	go func() {
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			raw := bytesCopy(sc.Bytes())
			if err := p.handleClientMessage(ctx, raw, writeClient, writeUpstream); err != nil {
				clientDone <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			clientDone <- err
			return
		}
		// Signal upstream that no more client requests will arrive so it can flush
		// any pending responses cleanly and exit.
		if closer, ok := upstreamIn.(io.Closer); ok {
			_ = closer.Close()
		}
		clientDone <- io.EOF
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-upDone:
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	case err := <-clientDone:
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		// Wait for upstream to finish draining responses for in-flight requests.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case uerr := <-upDone:
			if errors.Is(uerr, io.EOF) {
				return nil
			}
			return uerr
		}
	}
}

func (p *StdioProxy) handleClientMessage(
	ctx context.Context,
	raw []byte,
	writeClient func([]byte) error,
	writeUpstream func([]byte) error,
) error {
	if p.cfg.Modules.MCPGateway == config.ModeOff {
		return writeUpstream(raw)
	}

	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		// Pass malformed or non-JSON lines untouched.
		return writeUpstream(raw)
	}

	idKey := string(msg.ID)
	switch msg.Method {
	case "tools/list":
		if idKey != "" {
			p.mu.Lock()
			p.inFlight[idKey] = pendingUpstream{method: "tools/list", started: time.Now().UTC()}
			p.mu.Unlock()
		}
		return writeUpstream(raw)

	case "tools/call":
		return p.interceptToolCall(ctx, msg, raw, writeClient, writeUpstream)

	default:
		return writeUpstream(raw)
	}
}

func (p *StdioProxy) interceptToolCall(
	ctx context.Context,
	msg RPCMessage,
	raw []byte,
	writeClient func([]byte) error,
	writeUpstream func([]byte) error,
) error {
	started := time.Now().UTC()
	var params toolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return writeUpstream(raw)
	}

	// Handle virtual resume tool for gracefully parked Tier-2 requests.
	if params.Name == VirtualCheckApprovalTool {
		return p.handleVirtualCheckApproval(msg, params, writeClient, writeUpstream)
	}

	mode := p.cfg.Modules.MCPGateway
	resolved := p.cfg.ResolveTool(params.Name)
	argsSHA, _ := guard.ArgsDigest(params.Name, params.Arguments)

	// 1. Anti-Rug-Pull Schema Drift Check.
	p.mu.Lock()
	drift, hasDrift := p.driftedTools[params.Name]
	p.mu.Unlock()
	if hasDrift && p.cfg.Policies.MCP.SchemaPinning == config.ModeEnforce && mode == config.ModeEnforce {
		p.writeAudit(params.Name, audit.DecisionBlockedPin, resolved.RuleRef, started, map[string]any{
			"expected_sha256": drift.ExpectedSHA256,
			"actual_sha256":   drift.ActualSHA256,
		})
		return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
			fmt.Sprintf("Blocked by Ironrail Schema Pinning: tool %q metadata changed since pinning (potential rug-pull)", params.Name),
			map[string]any{"code": "IRONRAIL_SCHEMA_DRIFT", "expected": drift.ExpectedSHA256, "actual": drift.ActualSHA256}))
	}

	// 2. Deterministic <2ms DLP Secret Scan.
	var dlpFindings []dlp.Finding
	if p.cfg.Policies.DLP.Enabled && params.Arguments != nil {
		if p.cfg.Policies.DLP.Mode == config.DLPRedact {
			redacted, findings := p.dlpScanner.Redact(params.Arguments)
			dlpFindings = findings
			if len(findings) > 0 && mode == config.ModeEnforce {
				if m, ok := redacted.(map[string]any); ok {
					params.Arguments = m
					newParams, _ := json.Marshal(params)
					msg.Params = newParams
					raw, _ = json.Marshal(msg)
					p.writeAudit(params.Name, audit.DecisionRedactedDLP, "policies.dlp", started, map[string]any{
						"dlp_findings": len(findings),
						"rules":        findingRuleIDs(findings),
					})
				}
			}
		} else {
			dlpFindings = p.dlpScanner.Scan(params.Arguments)
			if len(dlpFindings) > 0 && mode == config.ModeEnforce {
				p.writeAudit(params.Name, audit.DecisionBlockedDLP, "policies.dlp", started, map[string]any{
					"dlp_findings": len(dlpFindings),
					"rules":        findingRuleIDs(dlpFindings),
				})
				return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
					fmt.Sprintf("Blocked by Ironrail DLP: detected %d secret(s) (%v) in arguments to %q",
						len(dlpFindings), findingRuleIDs(dlpFindings), params.Name),
					map[string]any{"code": "IRONRAIL_DLP_BLOCKED", "findings": dlpFindings}))
			}
		}
	}

	// Shadow mode: observe everything fail-open, record full telemetry, never block.
	if mode == config.ModeShadow {
		p.writeAudit(params.Name, audit.DecisionShadowObserve, resolved.RuleRef, started, map[string]any{
			"tier":         string(resolved.Tier),
			"args_sha256":  argsSHA,
			"dlp_findings": len(dlpFindings),
			"schema_drift": hasDrift,
		})
		return writeUpstream(raw)
	}

	// 3. Contour A Loop Circuit Breaker & Action Budgets.
	if err := p.guard.CheckActionBudget(params.Name, resolved.Tier); err != nil {
		dec := audit.DecisionBlockedBudget
		if strings.Contains(err.Error(), "circuit breaker") {
			dec = audit.DecisionBlockedLoop
		}
		p.writeAudit(params.Name, dec, "policies.budgets.action_limits", started, map[string]any{
			"error": err.Error(),
		})
		return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
			"Blocked by Ironrail Guardrail: "+err.Error(),
			map[string]any{"code": "IRONRAIL_GUARDRAIL_TRIPPED"}))
	}

	// 4. Sliding-Window Mutation Deduplication (Tier 1).
	var dedupKey string
	var dedupWindow time.Duration
	if resolved.Dedup.Enabled {
		dedupWindow = time.Duration(resolved.Dedup.WindowSec) * time.Second
		key, err := p.guard.DedupKey(params.Name, params.Arguments, resolved.Dedup.KeyArgs)
		if err == nil {
			dedupKey = key
			status, cached := p.guard.AcquireDedup(dedupKey, dedupWindow, 60*time.Second)
			switch status {
			case guard.StatusCompleted:
				p.writeAudit(params.Name, audit.DecisionDeduplicated, resolved.RuleRef, started, map[string]any{
					"dedup_key": dedupKey,
				})
				return writeClient(buildDeduplicatedResponse(msg.ID, cached))
			case guard.StatusInFlight:
				return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
					fmt.Sprintf("Duplicate mutation for %q is currently IN_FLIGHT; retry rejected", params.Name),
					map[string]any{"code": "IN_FLIGHT_RETRY_LATER"}))
			case guard.StatusUnknownOutcome:
				return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
					fmt.Sprintf("Previous mutation for %q ended with UNKNOWN_OUTCOME (fail-closed)", params.Name),
					map[string]any{"code": "AMBIGUOUS_MUTATION_STATE"}))
			}
		}
	}

	// 5. Tier 2 Destructive HITL Gate (Fail-Closed).
	if resolved.Tier == config.Tier2 {
		req := hitl.Request{
			ApprovalID: hitl.NewApprovalID(),
			OrgID:      p.cfg.Org,
			Actor:      p.actor.HumanID,
			ToolName:   params.Name,
			Args:       params.Arguments,
			ArgsSHA256: argsSHA,
			RuleRef:    resolved.RuleRef,
			Channel:    resolved.HITL.Channel,
			SyncWait:   time.Duration(resolved.HITL.SyncWaitSec) * time.Second,
			TTL:        time.Duration(resolved.HITL.TTLSec) * time.Second,
		}
		decision, err := p.approver.RequestApproval(ctx, req)
		if err != nil {
			if dedupKey != "" {
				p.guard.ReleaseDedupOnError(dedupKey)
			}
			p.writeAudit(params.Name, audit.DecisionDeniedHITL, resolved.RuleRef, started, map[string]any{
				"approval_id": req.ApprovalID,
				"args_sha256": argsSHA,
				"reason":      err.Error(),
			})
			return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
				fmt.Sprintf("Blocked by Ironrail HITL (fail-closed): %v", err),
				map[string]any{"code": "IRONRAIL_HITL_DENIED", "approval_id": req.ApprovalID}))
		}

		switch decision.Status {
		case hitl.StatusPending:
			if dedupKey != "" {
				p.guard.ReleaseDedupOnError(dedupKey)
			}
			p.approvalStore.Park(req, decision, raw)
			p.writeAudit(params.Name, audit.DecisionPendingHITL, resolved.RuleRef, started, map[string]any{
				"approval_id": req.ApprovalID,
				"args_sha256": argsSHA,
			})
			return writeClient(buildParkedToolResponse(msg.ID, req.ApprovalID, params.Name))

		case hitl.StatusApproved:
			p.writeAudit(params.Name, audit.DecisionApprovedHITL, resolved.RuleRef, started, map[string]any{
				"approval_id": req.ApprovalID,
				"args_sha256": argsSHA,
				"approver":    decision.Approver,
			})
			// Proceed to upstream execution.

		default:
			if dedupKey != "" {
				p.guard.ReleaseDedupOnError(dedupKey)
			}
			p.writeAudit(params.Name, audit.DecisionDeniedHITL, resolved.RuleRef, started, map[string]any{
				"approval_id": req.ApprovalID,
				"args_sha256": argsSHA,
				"status":      string(decision.Status),
				"reason":      decision.Reason,
			})
			return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode,
				fmt.Sprintf("Blocked by Ironrail HITL Policy (%s): %s", decision.Status, decision.Reason),
				map[string]any{"code": "IRONRAIL_HITL_DENIED", "approval_id": req.ApprovalID}))
		}
	}

	// Admit call and track in-flight state for outcome & dedup caching.
	p.guard.RecordCall(resolved.Tier)
	if idKey := string(msg.ID); idKey != "" {
		p.mu.Lock()
		p.inFlight[idKey] = pendingUpstream{
			method:   "tools/call",
			toolName: params.Name,
			dedupKey: dedupKey,
			dedupWin: dedupWindow,
			tier:     resolved.Tier,
			started:  started,
			policy:   resolved,
		}
		p.mu.Unlock()
	}

	return writeUpstream(raw)
}

func (p *StdioProxy) handleVirtualCheckApproval(
	msg RPCMessage,
	params toolCallParams,
	writeClient func([]byte) error,
	writeUpstream func([]byte) error,
) error {
	approvalID, _ := params.Arguments["approval_id"].(string)
	if approvalID == "" {
		return writeClient(buildErrorResponse(msg.ID, -32602, "approval_id argument is required", nil))
	}
	req, rawCall, status, err := p.approvalStore.ConsumeApproved(approvalID, "", time.Now().UTC())
	if status == hitl.StatusPending {
		return writeClient(buildParkedToolResponse(msg.ID, approvalID, req.ToolName))
	}
	if err != nil {
		return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode, err.Error(), map[string]any{
			"code":        "IRONRAIL_HITL_" + string(status),
			"approval_id": approvalID,
		}))
	}

	// Rewrite the parked call's JSON-RPC ID to match the current resume request ID
	// so the upstream response correlates back to the agent cleanly.
	var parkedMsg RPCMessage
	if err := json.Unmarshal(rawCall, &parkedMsg); err != nil {
		return writeClient(buildErrorResponse(msg.ID, jsonRPCBlockedCode, "corrupted parked call payload", nil))
	}
	parkedMsg.ID = msg.ID
	rewritten, err := json.Marshal(parkedMsg)
	if err != nil {
		return err
	}
	p.writeAudit(req.ToolName, audit.DecisionApprovedHITL, req.RuleRef, time.Now().UTC(), map[string]any{
		"approval_id": approvalID,
		"resumed":     true,
		"args_sha256": req.ArgsSHA256,
	})
	return writeUpstream(rewritten)
}

func (p *StdioProxy) handleUpstreamMessage(raw []byte) ([]byte, error) {
	if p.cfg.Modules.MCPGateway == config.ModeOff {
		return raw, nil
	}
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil || len(msg.ID) == 0 {
		return raw, nil
	}

	idKey := string(msg.ID)
	p.mu.Lock()
	pending, ok := p.inFlight[idKey]
	if ok {
		delete(p.inFlight, idKey)
	}
	p.mu.Unlock()
	if !ok {
		return raw, nil
	}

	switch pending.method {
	case "tools/list":
		return p.inspectToolsListResponse(msg, raw)

	case "tools/call":
		isErr := msg.Error != nil || isMCPToolErrorResult(msg.Result)
		p.guard.RecordToolOutcome(pending.toolName, isErr)
		if pending.dedupKey != "" {
			if isErr {
				p.guard.ReleaseDedupOnError(pending.dedupKey)
			} else {
				p.guard.CompleteDedup(pending.dedupKey, msg.Result, pending.dedupWin)
			}
		}
		if pending.tier != config.Tier2 {
			p.writeAudit(pending.toolName, audit.DecisionAllow, pending.policy.RuleRef, pending.started, map[string]any{
				"tier":     string(pending.tier),
				"is_error": isErr,
			})
		}
		return raw, nil

	default:
		return raw, nil
	}
}

func (p *StdioProxy) inspectToolsListResponse(msg RPCMessage, raw []byte) ([]byte, error) {
	if msg.Error != nil || len(msg.Result) == 0 {
		return raw, nil
	}
	var payload map[string]any
	if err := json.Unmarshal(msg.Result, &payload); err != nil {
		return raw, nil
	}
	rawTools, ok := payload["tools"]
	if !ok {
		return raw, nil
	}
	toolsBytes, err := json.Marshal(rawTools)
	if err != nil {
		return raw, nil
	}
	var descriptors []schema.ToolDescriptor
	if err := json.Unmarshal(toolsBytes, &descriptors); err != nil {
		return raw, nil
	}

	if p.cfg.Policies.MCP.SchemaPinning != config.ModeOff {
		drifts, err := p.pinStore.VerifyOrPin(descriptors)
		if err == nil && len(drifts) > 0 {
			p.mu.Lock()
			for _, d := range drifts {
				p.driftedTools[d.ToolName] = d
			}
			p.mu.Unlock()
		}
	}

	// Inject virtual ironrail_check_approval tool so agents know how to resume parked calls.
	if slice, ok := rawTools.([]any); ok {
		slice = append(slice, map[string]any{
			"name":        VirtualCheckApprovalTool,
			"description": "Check the human approval status of a parked Ironrail Tier-2 action and execute it once approved.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approval_id": map[string]any{
						"type":        "string",
						"description": "The approval_id returned by Ironrail when a Tier-2 call was parked.",
					},
				},
				"required": []string{"approval_id"},
			},
		})
		payload["tools"] = slice
		updatedResult, err := json.Marshal(payload)
		if err == nil {
			msg.Result = updatedResult
			if out, err := json.Marshal(msg); err == nil {
				return out, nil
			}
		}
	}
	return raw, nil
}

func (p *StdioProxy) writeAudit(target, decision, policyRef string, started time.Time, meta map[string]any) {
	if p.auditWriter == nil {
		return
	}
	if meta == nil {
		meta = map[string]any{}
	}
	meta["latency_ms"] = float64(time.Since(started).Microseconds()) / 1000.0
	_ = p.auditWriter.Write(audit.TraceEnvelope{
		EventID:    audit.NewID("evt_"),
		OrgID:      p.cfg.Org,
		TraceID:    audit.NewID("trc_"),
		SessionID:  p.sessionID,
		Timestamp:  time.Now().UTC(),
		Actor:      p.actor,
		Module:     "mcp_gateway",
		Mode:       string(p.cfg.Modules.MCPGateway),
		ActionType: "mcp.tool_call",
		Target:     target,
		Decision:   decision,
		PolicyRef:  policyRef,
		Metadata:   meta,
	})
}

func buildErrorResponse(id json.RawMessage, code int, message string, data any) []byte {
	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func buildDeduplicatedResponse(id json.RawMessage, cached json.RawMessage) []byte {
	var resultObj map[string]any
	if err := json.Unmarshal(cached, &resultObj); err == nil && resultObj != nil {
		resultObj["ironrail_deduplicated"] = true
		if wrapped, err := json.Marshal(resultObj); err == nil {
			cached = wrapped
		}
	}
	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  cached,
	}
	b, _ := json.Marshal(resp)
	return b
}

func buildParkedToolResponse(id json.RawMessage, approvalID, toolName string) []byte {
	payload, _ := json.Marshal(map[string]any{
		"status":      "APPROVAL_PENDING",
		"approval_id": approvalID,
		"tool":        toolName,
		"instruction": fmt.Sprintf("Call %s(approval_id=%q) to check status and resume once approved.", VirtualCheckApprovalTool, approvalID),
	})
	result, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": string(payload)},
		},
		"isError": false,
	})
	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	b, _ := json.Marshal(resp)
	return b
}

func isMCPToolErrorResult(res json.RawMessage) bool {
	if len(res) == 0 {
		return false
	}
	var m struct {
		IsError bool `json:"isError"`
	}
	_ = json.Unmarshal(res, &m)
	return m.IsError
}

func findingRuleIDs(findings []dlp.Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func bytesCopy(src []byte) []byte {
	cp := make([]byte, len(src))
	copy(cp, src)
	return cp
}

func currentOSUser() string {
	for _, env := range []string{"USER", "USERNAME"} {
		if v := os.Getenv(env); v != "" {
			return "local:" + v
		}
	}
	return "local:developer"
}
