package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionAndStdinAndFormats(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-version"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for -version, got %d", code)
	}
	if !strings.Contains(out.String(), "kube-rbac-audit ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	hardened := filepath.Join("..", "..", "testdata", "hardened-manifests.yaml")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-fail-on", "low", hardened}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on hardened baseline, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	insecure := filepath.Join("..", "..", "testdata", "insecure-manifests.yaml")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "sarif", "-fail-on", "high", insecure}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on insecure manifests, got %d", code)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF output: %v", err)
	}

	stdinManifest := strings.NewReader("apiVersion: v1\nkind: Pod\nmetadata:\n  name: piped\nspec:\n  containers:\n    - name: app\n      image: busybox\n")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "json", "-fail-on", "high", "-"}, stdinManifest, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 when only low/medium findings and -fail-on high, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "markdown", hardened}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for hardened markdown, got %d", code)
	}
	if !strings.Contains(out.String(), "No RBAC or Pod Security issues found") {
		t.Fatalf("unexpected hardened markdown output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-format", "markdown", insecure}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for insecure markdown, got %d", code)
	}
	if !strings.Contains(out.String(), "| `CRITICAL` | `KRA001` |") || !strings.Contains(out.String(), "`KRA108`") {
		t.Fatalf("unexpected insecure markdown output: %q", out.String())
	}
}
