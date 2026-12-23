// Package rules holds the detection rules. Rules are data (rules.json, embedded
// at build time) so they can be reviewed and extended without touching code.
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/visnushiva/keyvane-scan/internal/finding"
)

//go:embed rules.json
var defaultRules []byte

// Rule matches a crypto primitive in source or config text.
type Rule struct {
	ID          string              `json:"id"`
	Algorithm   string              `json:"algorithm"`
	Primitive   string              `json:"primitive"`
	Risk        finding.QuantumRisk `json:"risk"`
	Severity    finding.Severity    `json:"severity"`
	Kind        finding.Kind        `json:"kind"`
	Languages   []string            `json:"languages"` // file extensions or names, e.g. ".go", ".java", "nginx.conf"; "*" for all text
	Pattern     string              `json:"pattern"`
	Replacement string              `json:"replacement"`
	References  []string            `json:"references"`

	re *regexp.Regexp
}

// Set is a compiled rule set.
type Set struct {
	Rules []*Rule
}

// Default returns the embedded rule set.
func Default() (*Set, error) { return Parse(defaultRules) }

// Parse compiles a JSON rule list.
func Parse(data []byte) (*Set, error) {
	var rs []*Rule
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	seen := map[string]bool{}
	for _, r := range rs {
		if r.ID == "" || r.Pattern == "" || r.Algorithm == "" {
			return nil, fmt.Errorf("rules: rule %q needs id, algorithm and pattern", r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rules: duplicate id %q", r.ID)
		}
		seen[r.ID] = true
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", r.ID, err)
		}
		r.re = re
	}
	return &Set{Rules: rs}, nil
}

// AppliesTo reports whether the rule should run on the file at path.
func (r *Rule) AppliesTo(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	for _, l := range r.Languages {
		l = strings.ToLower(l)
		if l == "*" || l == ext || l == base {
			return true
		}
	}
	return false
}

// Match returns the byte ranges in line that the rule matches.
func (r *Rule) Match(line string) bool { return r.re.MatchString(line) }

// ForFile returns the rules that apply to path.
func (s *Set) ForFile(path string) []*Rule {
	var out []*Rule
	for _, r := range s.Rules {
		if r.AppliesTo(path) {
			out = append(out, r)
		}
	}
	return out
}
