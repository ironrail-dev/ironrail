// Command ironrail is the open-source (Apache 2.0) deterministic MCP edge proxy
// and audit report CLI for autonomous AI agents.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/ironrail-dev/ironrail/internal/audit"
	"github.com/ironrail-dev/ironrail/internal/config"
	"github.com/ironrail-dev/ironrail/internal/hitl"
	"github.com/ironrail-dev/ironrail/internal/proxy"
	"github.com/ironrail-dev/ironrail/internal/schema"
)

var (
	version = "0.1.0-dev"
	commit  = "local"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "proxy":
		err = runProxy(os.Args[2:])
	case "init":
		err = runInit(os.Args[2:])
	case "report":
		err = runReport(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("ironrail %s (%s)\n", version, commit)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "ironrail: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "ironrail: %v\n", err)
		os.Exit(1)
	}
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	cfgPath := fs.String("config", "ironrail.yaml", "Path to ironrail.yaml policy file")
	modeOverride := fs.String("mode", "", "Optional mode override (off, shadow, enforce)")
	auditPath := fs.String("audit-log", defaultStatePath("audit.jsonl"), "Path to local append-only TraceEnvelope JSONL log")
	pinsPath := fs.String("pins-file", defaultStatePath("schema-pins.json"), "Path to local SHA-256 tool schema pin store")
	slackWebhook := fs.String("slack-webhook", os.Getenv("IRONRAIL_SLACK_WEBHOOK_URL"), "Optional Slack Incoming Webhook URL for Tier-2 alerts")
	actor := fs.String("actor", os.Getenv("IRONRAIL_ACTOR"), "Actor identifier written to audit logs")
	harness := fs.String("harness", "claude-code", "Agent harness label (e.g. claude-code, cursor, codex)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing upstream MCP command (usage: ironrail proxy [flags] -- <command> [args...])")
	}

	var cfg *config.Config
	var err error
	if _, statErr := os.Stat(*cfgPath); statErr == nil {
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = config.DefaultConfig()
	}

	if *modeOverride != "" {
		cfg.Modules.MCPGateway = config.Mode(*modeOverride)
		if err := cfg.Validate(); err != nil {
			return err
		}
	}

	pinStore, err := schema.OpenPinStore(*pinsPath)
	if err != nil {
		return err
	}
	auditWriter, err := audit.OpenFile(*auditPath)
	if err != nil {
		return err
	}
	defer auditWriter.Close()

	var approver hitl.Approver = &hitl.LocalTTYApprover{ActorTag: *actor}
	if *slackWebhook != "" {
		approver = &hitl.SlackWebhookNotifier{
			WebhookURL: *slackWebhook,
			Next:       approver,
		}
	}

	p, err := proxy.NewStdioProxy(proxy.Options{
		Config:       cfg,
		ActorID:      *actor,
		AgentHarness: *harness,
		PinStore:     pinStore,
		Approver:     approver,
		AuditWriter:  auditWriter,
	})
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Write startup banner strictly to stderr (stdout belongs to JSON-RPC).
	fmt.Fprintf(os.Stderr, "▀▄▀ ironrail proxy %s [%s] -> %s\n▄▀▄\n", version, cfg.Modules.MCPGateway, cmdArgs[0])
	return p.RunCommand(ctx, os.Stdin, os.Stdout, cmdArgs[0], cmdArgs[1:]...)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("output", "ironrail.yaml", "Destination path for generated ironrail.yaml")
	force := fs.Bool("force", false, "Overwrite existing config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%q already exists (pass --force to overwrite)", *outPath)
		}
	}
	raw, err := yaml.Marshal(config.DefaultConfig())
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
		return fmt.Errorf("write %q: %w", *outPath, err)
	}
	fmt.Fprintf(os.Stdout, "Created %s (schema_version: %q)\n", *outPath, config.SchemaVersionV1)
	return nil
}

func runReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	auditPath := fs.String("audit-log", defaultStatePath("audit.jsonl"), "Path to TraceEnvelope JSONL log")
	days := fs.Int("days", 7, "Lookback window in days (0 = all events)")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	summary, err := audit.BuildReport(*auditPath, *days)
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	case "text":
		summary.RenderText(os.Stdout)
		return nil
	default:
		return fmt.Errorf("unsupported format %q (allowed: text, json)", *format)
	}
}

func defaultStatePath(filename string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".ironrail", filename)
	}
	return filepath.Join(home, ".ironrail", filename)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Ironrail — Deterministic MCP Action Gateway (Apache 2.0 Edge Proxy)

Usage:
  ironrail init   [--output ironrail.yaml] [--force]
  ironrail proxy  [--config ironrail.yaml] [--mode shadow|enforce] -- <mcp-cmd> [args...]
  ironrail report [--audit-log ~/.ironrail/audit.jsonl] [--days 7] [--format text|json]
  ironrail version

Environment Variables:
  IRONRAIL_SLACK_WEBHOOK_URL   Optional Slack webhook for Tier-2 interception alerts
  IRONRAIL_ACTOR               Override local actor identity recorded in TraceEnvelope
  IRONRAIL_NO_TTY              Set to 1 to disable local TTY prompts (always fail-closed)
`)
}
