// Command keyvane-scan finds quantum-vulnerable and broken cryptography in a
// directory tree: source code, configuration, certificates and keys.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/visnushiva/keyvane-scan/internal/finding"
	"github.com/visnushiva/keyvane-scan/internal/report"
	"github.com/visnushiva/keyvane-scan/internal/rules"
	"github.com/visnushiva/keyvane-scan/internal/scan"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `keyvane-scan finds quantum-vulnerable cryptography.

Usage:
  keyvane-scan [flags] [path]      scan path (default ".")
  keyvane-scan rules               list the built-in rules
  keyvane-scan version             print the version

Flags:
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Fprintln(stdout, "keyvane-scan", version)
			return 0
		case "rules":
			return listRules(stdout, stderr)
		}
	}
	fs := flag.NewFlagSet("keyvane-scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: "+strings.Join(report.Formats, ", "))
	out := fs.String("o", "", "write the report to this file instead of stdout")
	minSev := fs.String("min-severity", "", "only report findings at or above: low, medium, high")
	failOn := fs.String("fail-on", "", "exit with code 1 if any finding is at or above this severity (for CI)")
	exclude := fs.String("exclude", "", "comma-separated directory names to skip")
	rulesFile := fs.String("rules", "", "use this JSON rules file instead of the built-in rules")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	if _, err := os.Stat(root); err != nil {
		fmt.Fprintln(stderr, "keyvane-scan:", err)
		return 2
	}
	rs, err := loadRules(*rulesFile)
	if err != nil {
		fmt.Fprintln(stderr, "keyvane-scan:", err)
		return 2
	}
	var excl []string
	for _, e := range strings.Split(*exclude, ",") {
		if e = strings.TrimSpace(e); e != "" {
			excl = append(excl, e)
		}
	}
	res, err := scan.Run(root, rs, scan.Options{Exclude: excl, MinSeverity: finding.Severity(*minSev)})
	if err != nil {
		fmt.Fprintln(stderr, "keyvane-scan:", err)
		return 2
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "keyvane-scan:", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(w, *format, res, version); err != nil {
		fmt.Fprintln(stderr, "keyvane-scan:", err)
		return 2
	}
	if *failOn != "" {
		limit := finding.SeverityRank(finding.Severity(*failOn))
		for _, f := range res.Findings {
			if finding.SeverityRank(f.Severity) >= limit {
				return 1
			}
		}
	}
	return 0
}

func loadRules(path string) (*rules.Set, error) {
	if path == "" {
		return rules.Default()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return rules.Parse(data)
}

func listRules(stdout, stderr io.Writer) int {
	rs, err := rules.Default()
	if err != nil {
		fmt.Fprintln(stderr, "keyvane-scan:", err)
		return 2
	}
	for _, r := range rs.Rules {
		fmt.Fprintf(stdout, "%-20s %-8s %-11s %s\n", r.ID, r.Severity, r.Risk, r.Algorithm)
	}
	fmt.Fprintf(stdout, "%-20s %-8s %-11s %s\n", "KV-CERT", "medium", "vulnerable", "X.509 certificates (RSA/ECDSA/Ed25519)")
	fmt.Fprintf(stdout, "%-20s %-8s %-11s %s\n", "KV-KEY", "high", "vulnerable", "Key files (RSA/EC/DSA/SSH)")
	return 0
}
