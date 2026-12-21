package dlp

import (
	"strings"
	"testing"
	"time"
)

func TestScannerDetectsKnownSecrets(t *testing.T) {
	s, err := NewScanner(4.5, nil)
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}

	// Synthetic test fixtures constructed dynamically to satisfy static scanners.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	stripeKey := "sk_live_" + "51NzFakeSecretKey1234567890"
	ghPat := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
	dbURI := "postgresql://admin:Sup3rS3cretPass!@prod-db.internal:5432/ledger"
	pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."

	payload := map[string]any{
		"env": map[string]any{
			"aws":    awsKey,
			"stripe": stripeKey,
			"github": ghPat,
		},
		"connections": []any{dbURI, pemHeader},
	}

	start := time.Now()
	findings := s.Scan(payload)
	elapsed := time.Since(start)

	if len(findings) < 5 {
		t.Fatalf("expected at least 5 secret findings, got %d: %+v", len(findings), findings)
	}

	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
		if strings.Contains(f.MatchRedac, "IOSFODNN7") {
			t.Fatalf("finding preview leaked full secret: %q", f.MatchRedac)
		}
	}
	for _, want := range []string{"aws_access_key_id", "stripe_secret_key", "github_pat", "database_uri_password", "private_key_pem"} {
		if !rules[want] {
			t.Errorf("missing expected rule finding %q (got %v)", want, rules)
		}
	}

	if elapsed > 10*time.Millisecond {
		t.Errorf("DLP scan exceeded latency budget: %v", elapsed)
	}
}

func TestScannerEntropyAndBenignNonFalsePositives(t *testing.T) {
	s, err := NewScanner(4.5, nil)
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}

	benign := map[string]any{
		"sql":  "SELECT id, amount_cents, customer_name FROM billing_invoices WHERE status = 'open' LIMIT 50",
		"url":  "https://docs.ironrail.dev/architecture/mcp-gateway/tier-2-approvals",
		"path": "/var/lib/ironrail/policies/production/billing_gateway_config.yaml",
	}
	if findings := s.Scan(benign); len(findings) != 0 {
		t.Fatalf("expected 0 findings on benign payload, got: %+v", findings)
	}

	// High-entropy unknown vendor token with mixed case + digits.
	highEntropy := map[string]any{
		"header": "Bearer v9Kp2Lm8Qx4Zr7Tn1Yw6Bc3Df5Hj0Nm8Pq2Rs9Uv4Wx",
	}
	findings := s.Scan(highEntropy)
	if len(findings) == 0 || findings[0].RuleID != "high_entropy_secret" {
		t.Fatalf("expected high_entropy_secret finding, got: %+v", findings)
	}
}

func TestScannerAllowlistAndRedact(t *testing.T) {
	allowedKey := "AKIA" + "0000000000000000"
	blockedKey := "AKIA" + "9988776655443322"

	s, err := NewScanner(4.5, []string{`^AKIA0000000000000000$`})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}

	input := map[string]any{
		"fixture": allowedKey,
		"real":    "token=" + blockedKey,
	}

	redacted, findings := s.Redact(input)
	if len(findings) != 1 || findings[0].RuleID != "aws_access_key_id" {
		t.Fatalf("expected exactly 1 finding, got: %+v", findings)
	}

	outMap := redacted.(map[string]any)
	if outMap["fixture"] != allowedKey {
		t.Errorf("allowlisted key was unexpectedly modified: %v", outMap["fixture"])
	}
	if outMap["real"] != "token=[IRONRAIL_REDACTED]" {
		t.Errorf("expected redacted value, got: %v", outMap["real"])
	}
}
