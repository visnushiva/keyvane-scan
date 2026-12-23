package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/visnushiva/keyvane-scan/internal/rules"
	"github.com/visnushiva/keyvane-scan/internal/scan"
)

func result(t *testing.T) *scan.Result {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run("../../testdata/src", rs, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestFormats(t *testing.T) {
	res := result(t)
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Write(&buf, f, res, "test"); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if f != "text" && !json.Valid(buf.Bytes()) {
			t.Fatalf("%s: output is not valid JSON", f)
		}
	}
	if err := Write(&bytes.Buffer{}, "xml", res, "test"); err == nil {
		t.Fatal("unknown format should fail")
	}
}

func TestCBOMShape(t *testing.T) {
	res := result(t)
	var buf bytes.Buffer
	if err := CBOM(&buf, res, "test", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" {
		t.Fatalf("header wrong: %v %v", doc["bomFormat"], doc["specVersion"])
	}
	if !strings.HasPrefix(doc["serialNumber"].(string), "urn:uuid:") {
		t.Fatal("serialNumber must be a urn:uuid")
	}
	comps := doc["components"].([]any)
	if len(comps) == 0 {
		t.Fatal("no components")
	}
	c := comps[0].(map[string]any)
	if c["type"] != "cryptographic-asset" {
		t.Fatalf("component type %v", c["type"])
	}
}

func TestTextMentionsReplacement(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, result(t)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "ML-DSA") {
		t.Fatal("text report should suggest post-quantum replacements")
	}
}
