package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visnushiva/keyvane-scan/internal/rules"
	"github.com/visnushiva/keyvane-scan/internal/scan"
)

// Reports must never carry scanned text. Every planted line triggers a rule and
// holds a marker; no output format may contain it.
func TestNoSourceTextInAnyFormat(t *testing.T) {
	const canary = "KVCANARY7f3a"
	dir := t.TempDir()
	for name, line := range map[string]string{
		"a.py":        `password = "` + canary + `"; h = hashlib.md5(password)`,
		"B.java":      `String ` + canary + ` = "x"; Cipher.getInstance("DESede/CBC/PKCS5Padding");`,
		"c.js":        `const ` + canary + ` = crypto.createHash("md5")`,
		"d.go":        `x := md5.New() // ` + canary,
		"nginx.conf":  `ssl_protocols TLSv1 TLSv1.1; # ` + canary,
		"sshd_config": `KexAlgorithms curve25519-sha256 # ` + canary,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(dir, rs, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	hit := map[string]bool{}
	for _, f := range res.Findings {
		hit[f.File] = true
	}
	if len(hit) != 6 {
		t.Fatalf("every planted file must produce a finding, or this test proves nothing: %v", hit)
	}
	for _, format := range Formats {
		var buf bytes.Buffer
		if err := Write(&buf, format, res, "test"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), canary) || strings.Contains(buf.String(), `"snippet"`) {
			t.Errorf("%s output contains scanned source text", format)
		}
	}
}
