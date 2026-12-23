// Package report writes scan results as text, JSON, SARIF or a CycloneDX CBOM.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/visnushiva/keyvane-scan/internal/finding"
	"github.com/visnushiva/keyvane-scan/internal/scan"
)

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "sarif", "cbom"}

// Write renders res in the named format.
func Write(w io.Writer, format string, res *scan.Result, version string) error {
	switch format {
	case "text", "":
		return Text(w, res)
	case "json":
		return writeJSON(w, res)
	case "sarif":
		return SARIF(w, res, version)
	case "cbom":
		return CBOM(w, res, version, time.Now().UTC())
	default:
		return fmt.Errorf("unknown format %q (use %s)", format, strings.Join(Formats, ", "))
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Text writes a human-readable report.
func Text(w io.Writer, res *scan.Result) error {
	s := res.Summary
	fmt.Fprintf(w, "keyvane-scan: %d files scanned, %d findings\n", s.FilesScanned, s.Findings)
	for _, r := range []finding.QuantumRisk{finding.Broken, finding.Vulnerable, finding.Weakened, finding.Safe} {
		if n := s.ByRisk[r]; n > 0 {
			fmt.Fprintf(w, "  %-11s %d\n", r, n)
		}
	}
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "\nNo quantum-vulnerable or broken cryptography found.")
		return nil
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRISK\tALGORITHM\tLOCATION\tRULE")
	for _, f := range res.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		alg := f.Algorithm
		if f.KeySize > 0 {
			alg = fmt.Sprintf("%s-%d", f.Algorithm, f.KeySize)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Risk, alg, loc, f.RuleID)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "\nSuggested replacements:")
	seen := map[string]bool{}
	var lines []string
	for _, f := range res.Findings {
		k := f.Algorithm + ": " + f.Replacement
		if !seen[k] {
			seen[k] = true
			lines = append(lines, k)
		}
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintln(w, "  - "+l)
	}
	return nil
}
