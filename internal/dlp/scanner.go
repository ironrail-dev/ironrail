// Package dlp implements Ironrail's deterministic <2ms secret scanner using
// compiled regex detectors and Shannon entropy analysis with zero LLM calls.
package dlp

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Finding describes a single secret or sensitive credential detected in tool arguments.
type Finding struct {
	RuleID     string  `json:"rule_id"`
	Path       string  `json:"path"`
	MatchRedac string  `json:"match_redacted"`
	Entropy    float64 `json:"entropy,omitempty"`
}

type detector struct {
	id string
	re *regexp.Regexp
}

var builtinDetectors = []detector{
	{id: "aws_access_key_id", re: regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`)},
	{id: "stripe_secret_key", re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`)},
	{id: "github_pat", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b|\bgithub_pat_[0-9A-Za-z_]{30,}\b`)},
	{id: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{id: "openai_anthropic_key", re: regexp.MustCompile(`\bsk-(?:ant-api\d{2}-|proj-)?[0-9A-Za-z_-]{24,}\b`)},
	{id: "gcp_api_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{id: "private_key_pem", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)},
	{id: "jwt_bearer_token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{id: "database_uri_password", re: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]{6,}@[^\s]+`)},
}

// highEntropyToken matches candidate secret-like tokens (24..256 base64/hex/url-safe chars).
var highEntropyToken = regexp.MustCompile(`[A-Za-z0-9+/_=-]{28,256}`)

// Scanner inspects nested JSON tool arguments for leaked secrets.
type Scanner struct {
	entropyMin float64
	allowlist  []*regexp.Regexp
}

// NewScanner constructs a deterministic DLP scanner. If entropyMin <= 0,
// the default threshold of 4.5 bits/char is used.
func NewScanner(entropyMin float64, allowlistPatterns []string) (*Scanner, error) {
	if entropyMin <= 0 {
		entropyMin = 4.5
	}
	allow := make([]*regexp.Regexp, 0, len(allowlistPatterns))
	for _, pat := range allowlistPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("compile dlp allowlist pattern %q: %w", pat, err)
		}
		allow = append(allow, re)
	}
	return &Scanner{
		entropyMin: entropyMin,
		allowlist:  allow,
	}, nil
}

// Scan inspects any JSON-decoded value (map, slice, string) and returns all findings.
func (s *Scanner) Scan(value any) []Finding {
	var findings []Finding
	s.walk(value, "$", &findings)
	return findings
}

// Redact returns a deep copy of value with all detected secret substrings replaced
// by "[IRONRAIL_REDACTED]", alongside the list of findings.
func (s *Scanner) Redact(value any) (any, []Finding) {
	var findings []Finding
	redacted := s.walkRedact(value, "$", &findings)
	return redacted, findings
}

func (s *Scanner) walk(v any, fieldPath string, out *[]Finding) {
	switch tv := v.(type) {
	case string:
		s.scanString(tv, fieldPath, out)
	case map[string]any:
		for k, child := range tv {
			s.walk(child, fieldPath+"."+k, out)
		}
	case []any:
		for i, child := range tv {
			s.walk(child, fmt.Sprintf("%s[%d]", fieldPath, i), out)
		}
	}
}

func (s *Scanner) walkRedact(v any, fieldPath string, out *[]Finding) any {
	switch tv := v.(type) {
	case string:
		return s.redactString(tv, fieldPath, out)
	case map[string]any:
		cp := make(map[string]any, len(tv))
		for k, child := range tv {
			cp[k] = s.walkRedact(child, fieldPath+"."+k, out)
		}
		return cp
	case []any:
		cp := make([]any, len(tv))
		for i, child := range tv {
			cp[i] = s.walkRedact(child, fmt.Sprintf("%s[%d]", fieldPath, i), out)
		}
		return cp
	default:
		return v
	}
}

func (s *Scanner) isAllowed(token string) bool {
	for _, re := range s.allowlist {
		if re.MatchString(token) {
			return true
		}
	}
	return false
}

func (s *Scanner) scanString(text, fieldPath string, out *[]Finding) {
	matchedByRegex := make(map[string]struct{})
	for _, det := range builtinDetectors {
		for _, m := range det.re.FindAllString(text, -1) {
			if s.isAllowed(m) {
				continue
			}
			matchedByRegex[m] = struct{}{}
			*out = append(*out, Finding{
				RuleID:     det.id,
				Path:       fieldPath,
				MatchRedac: maskPreview(m),
			})
		}
	}

	// Shannon entropy check for unknown vendor API keys / bearer secrets.
	// Skip obvious file paths, SQL identifiers, or URLs to keep false positives near zero.
	for _, tok := range highEntropyToken.FindAllString(text, -1) {
		if _, already := matchedByRegex[tok]; already {
			continue
		}
		if s.isAllowed(tok) || looksBenign(tok) {
			continue
		}
		ent := ShannonEntropy(tok)
		if ent >= s.entropyMin {
			*out = append(*out, Finding{
				RuleID:     "high_entropy_secret",
				Path:       fieldPath,
				MatchRedac: maskPreview(tok),
				Entropy:    math.Round(ent*100) / 100,
			})
		}
	}
}

func (s *Scanner) redactString(text, fieldPath string, out *[]Finding) string {
	var local []Finding
	s.scanString(text, fieldPath, &local)
	if len(local) == 0 {
		return text
	}
	*out = append(*out, local...)
	result := text
	for _, det := range builtinDetectors {
		result = det.re.ReplaceAllStringFunc(result, func(m string) string {
			if s.isAllowed(m) {
				return m
			}
			return "[IRONRAIL_REDACTED]"
		})
	}
	result = highEntropyToken.ReplaceAllStringFunc(result, func(tok string) string {
		if s.isAllowed(tok) || looksBenign(tok) {
			return tok
		}
		if ShannonEntropy(tok) >= s.entropyMin {
			return "[IRONRAIL_REDACTED]"
		}
		return tok
	})
	return result
}

// ShannonEntropy computes the information entropy (bits/character) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func looksBenign(tok string) bool {
	if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
		return true
	}
	if strings.HasPrefix(tok, "/") || strings.Count(tok, "/") >= 3 {
		return true
	}
	// Require mixed character classes (digits + letters) so long English/snake_case identifiers aren't flagged.
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	return !(hasDigit && (hasUpper || hasLower))
}

func maskPreview(secret string) string {
	if len(secret) <= 8 {
		return "***"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}
