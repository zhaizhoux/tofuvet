package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLIDemoListRulesAndSARIF(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--list-rules"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("--list-rules exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "TF001") || !strings.Contains(out.String(), "TF014") {
		t.Fatalf("unexpected --list-rules:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--demo"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("--demo expected exit 1, got %d", code)
	}
	if !strings.Contains(out.String(), "TF001") || !strings.Contains(out.String(), "TF003") {
		t.Fatalf("unexpected --demo:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--demo", "--format", "sarif", "--fail-on", "none"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("--demo sarif exit=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0:\n%s", out.String())
	}
}
