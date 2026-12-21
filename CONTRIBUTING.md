# Contributing to Ironrail

Thank you for contributing to the **Ironrail Edge Proxy** (Apache License 2.0).

## 1. Licensing, DCO, and Contributor License Agreement (CLA)

To maintain a clean intellectual property foundation for both the open-source Apache 2.0 Edge Proxy and enterprise deployments:

1. **Developer Certificate of Origin (DCO) Required:** Every commit **must** include a `Signed-off-by` trailer certifying you have the right to submit the work under the Apache License 2.0:
   ```bash
   git commit -s -m "fix(dlp): avoid false positive on base64 fixture paths"
   ```
2. **Contributor License Agreement (CLA):** Before non-trivial pull requests (architectural changes, new packages, or > 50 LOC) are merged, contributors are asked to confirm Ironrail's standard Apache-style Individual or Corporate CLA so upstream maintenance and dual-track commercial Control Plane integration remain legally unambiguous.
3. **Dependency Policy:** Zero GPL, LGPL, or AGPL dependencies (direct or transitive) are permitted. Prefer the Go standard library; new third-party modules require justification in the PR description.
4. **Trademark Separation:** Contributions cover code and documentation under Apache 2.0 and do not alter `TRADEMARK.md`.

## 2. Local Development Setup

Requirements: **Go 1.23+**.

```bash
# Run static checks
go vet ./...

# Run full unit & integration suite with race detector (Linux / macOS / Windows with CGO)
go test -race -count=1 ./...

# Build ironrail and demo-mcp-server binaries
make build
```

## 3. Architectural Invariants (PR Review Checklist)

All pull requests are reviewed against five non-negotiable invariants:

1. **Zero `stdout` Pollution in `proxy`:** `os.Stdout` belongs exclusively to newline-delimited JSON-RPC 2.0 frames. Diagnostics must go to `os.Stderr`; interactive prompts must use the controlling terminal (`/dev/tty` or `CONIN$`/`CONOUT$`).
2. **Deterministic Hot Path:** No external network calls, no LLM judges, and no unbounded allocations inside `tools/call` interception. DLP scans must remain `< 2ms` on typical payloads.
3. **Fail-Closed Tier-2 Invariant:** Tier-2 destructive policies must never silently fail open. Any timeout, missing TTY, error, or SHA-256 argument mismatch must block upstream execution.
4. **Immutable Spec Seams:** Changes to `ironrail.yaml` (`schema_version: "1"`) or `TraceEnvelope` v1 JSON fields must be strictly backward-compatible.
5. **Tests Required:** Every bug fix or policy feature must include deterministic unit tests (using injected clocks or `io.Pipe` streams—never `time.Sleep` flakiness).

## 4. Commit Style

Use concise Conventional Commits (`feat(proxy): ...`, `fix(guard): ...`, `docs: ...`, `test(hitl): ...`).
