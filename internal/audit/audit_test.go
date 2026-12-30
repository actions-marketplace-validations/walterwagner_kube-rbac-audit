package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditHardenedBaselineProducesZeroFindings(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "hardened-manifests.yaml")
	findings, err := AuditPath(path, Options{})
	if err != nil {
		t.Fatalf("AuditPath(%s) unexpected error: %v", path, err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened baseline, got %+v", findings)
	}
}

func TestAuditDetectsAllCoreRBACAndWorkloadRules(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "insecure-manifests.yaml")
	findings, err := AuditPath(path, Options{})
	if err != nil {
		t.Fatalf("AuditPath(%s) unexpected error: %v", path, err)
	}

	want := map[string]bool{
		"KRA001": false,
		"KRA002": false,
		"KRA003": false,
		"KRA004": false,
		"KRA005": false,
		"KRA006": false,
		"KRA007": false,
		"KRA101": false,
		"KRA102": false,
		"KRA103": false,
		"KRA104": false,
		"KRA105": false,
		"KRA106": false,
		"KRA107": false,
		"KRA108": false,
	}
	for _, f := range findings {
		if f.Line <= 0 {
			t.Errorf("finding %+v missing positive line number", f)
		}
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for rule, seen := range want {
		if !seen {
			t.Errorf("expected rule %s to trigger on insecure fixture; findings=%+v", rule, findings)
		}
	}
}

func TestAuditListAndIgnoreRules(t *testing.T) {
	manifest := `apiVersion: v1
kind: List
items:
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata:
      name: admin-all
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: ClusterRole
      name: cluster-admin
    subjects:
      - kind: Group
        name: system:authenticated
`
	dir := t.TempDir()
	p := filepath.Join(dir, "list.yaml")
	if err := os.WriteFile(p, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	findings, err := AuditPath(p, Options{IgnoreRules: map[string]bool{"KRA006": true}})
	if err != nil {
		t.Fatalf("AuditPath error: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "KRA001" {
		t.Fatalf("expected only KRA001 after ignoring KRA006, got %+v", findings)
	}
}

func TestAuditCronJobPodSpec(t *testing.T) {
	manifest := `apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-cleanup
  namespace: ops
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          containers:
            - name: runner
              image: alpine:3.20
              securityContext:
                privileged: true
                readOnlyRootFilesystem: true
                capabilities:
                  drop: ["ALL"]
`
	findings, err := AuditBytes("cronjob.yaml", []byte(manifest), Options{})
	if err != nil {
		t.Fatalf("AuditBytes error: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "KRA101" || findings[0].Resource != "ops/nightly-cleanup" {
		t.Fatalf("expected KRA101 on ops/nightly-cleanup, got %+v", findings)
	}
}
