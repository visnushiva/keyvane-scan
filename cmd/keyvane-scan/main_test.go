package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"../../testdata/src"}, &out, &errb); code != 0 {
		t.Fatalf("plain scan exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "findings") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	if code := run([]string{"-fail-on", "high", "../../testdata/src"}, &out, &errb); code != 1 {
		t.Fatalf("fail-on high should exit 1, got %d", code)
	}
	if code := run([]string{"-fail-on", "high", "../../testdata/src/clean.go"}, &out, &errb); code != 0 {
		t.Fatalf("clean file should exit 0, got %d", code)
	}
	if code := run([]string{"/does/not/exist"}, &out, &errb); code != 2 {
		t.Fatalf("missing path should exit 2, got %d", code)
	}
	if code := run([]string{"rules"}, &out, &errb); code != 0 {
		t.Fatalf("rules exit %d", code)
	}
}
