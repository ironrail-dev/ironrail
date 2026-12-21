// Package schema implements Anti-Rug-Pull SHA-256 Tool Schema Pinning.
//
// When an MCP server responds to tools/list, Ironrail computes a deterministic
// SHA-256 digest over each tool's name, description, and JSON Schema. If the
// upstream server silently mutates a tool's metadata later (prompt injection
// via tool description rug-pull), Ironrail detects the drift immediately.
package schema

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ToolDescriptor captures the security-critical fields of an MCP tool definition.
type ToolDescriptor struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

// PinRecord stores the trusted SHA-256 digest for a pinned tool.
type PinRecord struct {
	ToolName string    `json:"tool_name"`
	SHA256   string    `json:"sha256"`
	PinnedAt time.Time `json:"pinned_at"`
}

// DriftEvent reports a detected mismatch between a previously pinned tool schema
// and the current schema advertised by an MCP server.
type DriftEvent struct {
	ToolName       string `json:"tool_name"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ActualSHA256   string `json:"actual_sha256"`
}

// PinStore persists and verifies SHA-256 tool schema pins on local disk.
type PinStore struct {
	mu       sync.RWMutex
	filePath string
	pins     map[string]PinRecord
}

// OpenPinStore loads an existing pin store or initializes a new one at filePath.
// If filePath is empty, pins are kept in memory only.
func OpenPinStore(filePath string) (*PinStore, error) {
	ps := &PinStore{
		filePath: filePath,
		pins:     make(map[string]PinRecord),
	}
	if filePath == "" {
		return ps, nil
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ps, nil
		}
		return nil, fmt.Errorf("read schema pins %q: %w", filePath, err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &ps.pins); err != nil {
			return nil, fmt.Errorf("parse schema pins %q: %w", filePath, err)
		}
	}
	return ps, nil
}

// Digest computes the deterministic SHA-256 hex hash of a ToolDescriptor.
// Go's encoding/json deterministically sorts all map keys recursively.
func Digest(td ToolDescriptor) (string, error) {
	canonical, err := json.Marshal(struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema any    `json:"inputSchema"`
	}{
		Name:        td.Name,
		Description: td.Description,
		InputSchema: td.InputSchema,
	})
	if err != nil {
		return "", fmt.Errorf("marshal canonical tool descriptor %q: %w", td.Name, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyOrPin checks each tool against the stored pin. Unseen tools are pinned
// on first observation (TOFU); mutated tools are returned as DriftEvents.
func (ps *PinStore) VerifyOrPin(tools []ToolDescriptor) ([]DriftEvent, error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	var drifts []DriftEvent
	dirty := false
	now := time.Now().UTC()

	for _, td := range tools {
		if td.Name == "" {
			continue
		}
		actual, err := Digest(td)
		if err != nil {
			return nil, err
		}
		existing, ok := ps.pins[td.Name]
		if !ok {
			ps.pins[td.Name] = PinRecord{
				ToolName: td.Name,
				SHA256:   actual,
				PinnedAt: now,
			}
			dirty = true
			continue
		}
		if existing.SHA256 != actual {
			drifts = append(drifts, DriftEvent{
				ToolName:       td.Name,
				ExpectedSHA256: existing.SHA256,
				ActualSHA256:   actual,
			})
		}
	}

	if dirty && ps.filePath != "" {
		if err := ps.saveLocked(); err != nil {
			return drifts, err
		}
	}
	return drifts, nil
}

// GetPin returns the stored pin for a tool, if present.
func (ps *PinStore) GetPin(toolName string) (PinRecord, bool) {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	rec, ok := ps.pins[toolName]
	return rec, ok
}

func (ps *PinStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(ps.filePath), 0o700); err != nil {
		return fmt.Errorf("create schema pins dir: %w", err)
	}
	raw, err := json.MarshalIndent(ps.pins, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal schema pins: %w", err)
	}
	tmp := ps.filePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write schema pins temp file: %w", err)
	}
	return os.Rename(tmp, ps.filePath)
}
