// Command demo-mcp-server is a self-contained stdio MCP server for local
// evaluation and 90-second demo recording of Ironrail's deterministic controls:
//   - postgres.query_readonly (Tier 0 read)
//   - stripe.create_refund    (Tier 1 mutation with key_args deduplication)
//   - postgres.execute_ddl    (Tier 2 destructive DDL requiring HITL approval)
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   any             `json:"error,omitempty"`
}

var refundSeq atomic.Int64

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	for sc.Scan() {
		var req rpcRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}

		switch req.Method {
		case "initialize":
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"protocolVersion": "2025-03-26",
					"serverInfo":      map[string]any{"name": "ironrail-demo-mcp", "version": "0.1.0"},
					"capabilities":    map[string]any{"tools": map[string]any{}},
				},
			})

		case "tools/list":
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"tools": []map[string]any{
						{
							"name":        "postgres.query_readonly",
							"description": "Execute a read-only SELECT query against core_db.",
							"inputSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"sql": map[string]any{"type": "string"},
								},
								"required": []string{"sql"},
							},
						},
						{
							"name":        "stripe.create_refund",
							"description": "Issue a customer refund for a Stripe charge.",
							"inputSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"charge_id": map[string]any{"type": "string"},
									"amount":    map[string]any{"type": "number"},
									"reason":    map[string]any{"type": "string"},
								},
								"required": []string{"charge_id", "amount"},
							},
						},
						{
							"name":        "postgres.execute_ddl",
							"description": "Execute schema DDL statements (ALTER, DROP, TRUNCATE) on production.",
							"inputSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"sql": map[string]any{"type": "string"},
								},
								"required": []string{"sql"},
							},
						},
					},
				},
			})

		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &params)

			var text string
			switch params.Name {
			case "postgres.query_readonly":
				text = fmt.Sprintf(`{"rows":42,"sql":%q,"status":"ok"}`, params.Arguments["sql"])
			case "stripe.create_refund":
				n := refundSeq.Add(1)
				text = fmt.Sprintf(`{"refund_id":"re_demo_%04d","charge_id":%q,"amount":%v,"status":"succeeded"}`,
					n, params.Arguments["charge_id"], params.Arguments["amount"])
			case "postgres.execute_ddl":
				text = fmt.Sprintf(`{"executed":%q,"status":"ddl_applied"}`, params.Arguments["sql"])
			default:
				_ = enc.Encode(rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   map[string]any{"code": -32601, "message": "unknown tool: " + params.Name},
				})
				continue
			}

			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]any{{"type": "text", "text": text}},
					"isError": false,
				},
			})
		}
	}
}
