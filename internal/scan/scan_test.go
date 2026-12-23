package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visnushiva/keyvane-scan/internal/finding"
	"github.com/visnushiva/keyvane-scan/internal/rules"
)

func defaultRules(t *testing.T) *rules.Set {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestScanSourceAndConfig(t *testing.T) {
	res, err := Run("../../testdata/src", defaultRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{ // rule -> minimum number of hits
		"KV-GO-RSA": 1, "KV-GO-WEAKHASH": 1,
		"KV-JAVA-ASYM": 2, "KV-JAVA-WEAK": 1,
		"KV-PY-ASYM": 1, "KV-PY-WEAK": 1,
		"KV-JS-ASYM": 1, "KV-JS-WEAK": 1,
		"KV-CFG-TLS-OLD": 1, "KV-CFG-WEAKCIPHER": 1, "KV-CFG-KEX": 2,
		"KV-CFG-SSH-HOSTKEY": 1,
	}
	got := map[string]int{}
	for _, f := range res.Findings {
		got[f.RuleID]++
		if f.File == "clean.go" {
			t.Errorf("clean.go should have no findings, got %+v", f)
		}
	}
	for id, n := range want {
		if got[id] < n {
			t.Errorf("rule %s: got %d hits, want at least %d", id, got[id], n)
		}
	}
	// AES-GCM and SHA-256 must not be flagged.
	for _, f := range res.Findings {
		if f.File == "Payments.java" && f.Line == 9 {
			t.Errorf("AES/GCM flagged: %+v", f)
		}
		if f.File == "tokens.py" && f.Line == 6 {
			t.Errorf("sha256 flagged: %+v", f)
		}
	}
	if res.Summary.Findings != len(res.Findings) {
		t.Errorf("summary count %d != %d", res.Summary.Findings, len(res.Findings))
	}
}

func TestMinSeverityFilter(t *testing.T) {
	res, err := Run("../../testdata/src", defaultRules(t), Options{MinSeverity: finding.High})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Severity != finding.High {
			t.Errorf("got %s finding with min-severity high", f.Severity)
		}
	}
}

func TestExcludesDefaultDirs(t *testing.T) {
	dir := t.TempDir()
	nm := filepath.Join(dir, "node_modules", "lib")
	if err := os.MkdirAll(nm, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(nm, "x.js"), `crypto.createHash("md5")`)
	write(t, filepath.Join(dir, "app.js"), `crypto.createHash("md5")`)
	res, err := Run(dir, defaultRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "app.js" {
		t.Fatalf("want only app.js, got %+v", res.Findings)
	}
}

func TestCertificatesAndKeys(t *testing.T) {
	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank.example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "server.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pk8, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	write(t, filepath.Join(dir, "client.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8})))

	res, err := Run(dir, defaultRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var cert, key *finding.Finding
	for i := range res.Findings {
		f := &res.Findings[i]
		switch f.Kind {
		case finding.KindCertificate:
			cert = f
		case finding.KindKey:
			key = f
		}
	}
	if cert == nil || cert.Algorithm != "RSA" || cert.KeySize != 1024 || cert.Severity != finding.High {
		t.Errorf("certificate finding wrong: %+v", cert)
	}
	if key == nil || key.Algorithm != "ECDSA" || key.KeySize != 256 || key.Risk != finding.Vulnerable {
		t.Errorf("key finding wrong: %+v", key)
	}
}

func TestScanSingleFile(t *testing.T) {
	res, err := Run("../../testdata/src/legacy.go", defaultRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 || res.Findings[0].File != "legacy.go" {
		t.Fatalf("single-file scan: %+v", res.Findings)
	}
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTLSVersionsNotConfused(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "modern.conf"), "ssl_protocols TLSv1.2 TLSv1.3;\n")
	write(t, filepath.Join(dir, "old.conf"), "ssl_protocols TLSv1 TLSv1.2;\n")
	write(t, filepath.Join(dir, "old11.conf"), "ssl_protocols TLSv1.1 TLSv1.2;\n")
	res, err := Run(dir, defaultRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		if f.RuleID == "KV-CFG-TLS-OLD" {
			got[f.File] = true
		}
	}
	if got["modern.conf"] || !got["old.conf"] || !got["old11.conf"] {
		t.Fatalf("TLS version detection wrong: %v", got)
	}
}
