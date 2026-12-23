// Package scan walks a directory tree and reports cryptographic findings.
package scan

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/visnushiva/keyvane-scan/internal/finding"
	"github.com/visnushiva/keyvane-scan/internal/rules"
)

// Options control a scan.
type Options struct {
	MaxFileBytes int64    // files larger than this are skipped (default 2 MiB)
	Exclude      []string // directory names to skip, in addition to the defaults
	MinSeverity  finding.Severity
}

// Result is the output of a scan.
type Result struct {
	Root     string            `json:"root"`
	Findings []finding.Finding `json:"findings"`
	Summary  finding.Summary   `json:"summary"`
	Skipped  int               `json:"skipped_files"`
}

var defaultExcludes = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".idea": true, ".gradle": true,
}

// certExtensions are files that may hold PEM or DER certificates and keys.
var certExtensions = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true,
}

// Run scans root with the given rules.
func Run(root string, rs *rules.Set, opt Options) (*Result, error) {
	if opt.MaxFileBytes <= 0 {
		opt.MaxFileBytes = 2 << 20
	}
	excl := map[string]bool{}
	for k := range defaultExcludes {
		excl[k] = true
	}
	for _, e := range opt.Exclude {
		excl[e] = true
	}
	res := &Result{Root: root}
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			res.Skipped++
			return nil // unreadable entry: keep going
		}
		if d.IsDir() {
			if path != root && excl[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > opt.MaxFileBytes {
			res.Skipped++
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "." || rel == "" {
			rel = filepath.Base(path) // root itself is a file
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			res.Skipped++
			return nil
		}
		files++
		ext := strings.ToLower(filepath.Ext(path))
		if certExtensions[ext] || bytes.Contains(data, []byte("-----BEGIN ")) {
			res.Findings = append(res.Findings, ScanPEM(rel, data)...)
			if certExtensions[ext] {
				return nil
			}
		}
		if isBinary(data) {
			return nil
		}
		res.Findings = append(res.Findings, scanText(rel, data, rs.ForFile(path))...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	res.Findings = filterSeverity(res.Findings, opt.MinSeverity)
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if finding.SeverityRank(a.Severity) != finding.SeverityRank(b.Severity) {
			return finding.SeverityRank(a.Severity) > finding.SeverityRank(b.Severity)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	res.Summary = finding.Summarise(files, res.Findings)
	return res, nil
}

func scanText(file string, data []byte, rs []*rules.Rule) []finding.Finding {
	if len(rs) == 0 {
		return nil
	}
	var out []finding.Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		for _, r := range rs {
			if !r.Match(text) {
				continue
			}
			out = append(out, finding.Finding{
				RuleID: r.ID, Algorithm: r.Algorithm, Primitive: r.Primitive, Risk: r.Risk,
				Severity: r.Severity, Kind: r.Kind, File: file, Line: line,
				Snippet: snippet(text), Replacement: r.Replacement, References: r.References,
			})
		}
	}
	return out
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

func filterSeverity(fs []finding.Finding, min finding.Severity) []finding.Finding {
	if min == "" {
		return fs
	}
	out := fs[:0]
	for _, f := range fs {
		if finding.SeverityRank(f.Severity) >= finding.SeverityRank(min) {
			out = append(out, f)
		}
	}
	return out
}
