package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/walterwagner/kube-rbac-audit/internal/audit"
)

func TestWriteSARIFMapping(t *testing.T) {
	findings := []audit.Finding{
		{
			RuleID:      "KRA001",
			Severity:    audit.SeverityCritical,
			File:        "deploy\\rbac.yaml",
			Line:        14,
			Kind:        "ClusterRoleBinding",
			Resource:    "broad-admin",
			Message:     "binding grants built-in 'cluster-admin' ClusterRole",
			Remediation: "Use a scoped Role.",
		},
		{
			RuleID:      "KRA106",
			Severity:    audit.SeverityLow,
			File:        "deploy/app.yaml",
			Line:        9,
			Kind:        "Deployment",
			Resource:    "prod/api",
			Message:     "workload does not set automountServiceAccountToken: false",
			Remediation: "Disable automount.",
		},
	}

	var buf bytes.Buffer
	if err := Write(&buf, "0.1.0", findings); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	var doc Log
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF structure: %+v", doc)
	}
	if doc.Runs[0].Results[0].Level != "error" || doc.Runs[0].Results[1].Level != "note" {
		t.Fatalf("unexpected severity mapping: %+v", doc.Runs[0].Results)
	}
	if got := doc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "deploy/rbac.yaml" {
		t.Fatalf("expected slash-normalized URI, got %q", got)
	}
}
