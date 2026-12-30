package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Severity orders findings from lowest to highest risk.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// SeverityRank converts a Severity into an integer for threshold comparison.
func SeverityRank(s Severity) int {
	switch strings.ToLower(string(s)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

// ParseSeverity parses a case-insensitive severity threshold string.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected low, medium, high, or critical)", s)
	}
}

// Finding represents a single Kubernetes RBAC or Pod Security issue.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Kind        string   `json:"kind"`
	Resource    string   `json:"resource"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// Options configures auditing behavior.
type Options struct {
	IgnoreRules map[string]bool
}

// RuleCatalog describes every built-in rule for documentation and SARIF output.
var RuleCatalog = map[string]string{
	"KRA001": "Binding grants cluster-admin privileges",
	"KRA002": "RBAC role grants wildcard verbs and resources",
	"KRA003": "RBAC role grants privilege-escalation verbs (bind, escalate, or impersonate)",
	"KRA004": "RBAC role grants secret read or token-minting access",
	"KRA005": "RBAC role grants pod execution or admission webhook mutation",
	"KRA006": "RBAC binding targets broad anonymous or authenticated group",
	"KRA007": "ServiceAccount enables or does not disable automountServiceAccountToken",
	"KRA101": "Container runs in privileged mode",
	"KRA102": "Pod shares host PID, IPC, or network namespace",
	"KRA103": "Pod mounts a hostPath volume",
	"KRA104": "Container adds dangerous Linux capabilities",
	"KRA105": "Container allows privilege escalation or runs as root (UID 0)",
	"KRA106": "Workload does not opt out of automountServiceAccountToken",
	"KRA107": "Container lacks readOnlyRootFilesystem: true or capabilities.drop: [ALL]",
	"KRA108": "NetworkPolicy permits unrestricted wildcard ingress or egress",
}

var (
	dangerousCaps = map[string]bool{
		"ALL":             true,
		"SYS_ADMIN":       true,
		"NET_ADMIN":       true,
		"SYS_PTRACE":      true,
		"DAC_OVERRIDE":    true,
		"SYS_MODULE":      true,
		"SYS_RAWIO":       true,
		"BPF":             true,
		"PERFMON":         true,
		"DAC_READ_SEARCH": true,
	}

	sensitiveHostPaths = []string{
		"/var/run/docker.sock",
		"/run/containerd",
		"/var/run/crio",
		"/etc",
		"/proc",
		"/sys",
		"/root",
		"/var/lib/kubelet",
		"/var/log",
	}

	broadGroups = map[string]bool{
		"system:unauthenticated": true,
		"system:authenticated":   true,
		"system:anonymous":       true,
		"system:serviceaccounts": true,
	}
)

// AuditPath audits a single YAML/JSON manifest file or recursively walks a directory.
func AuditPath(target string, opts Options) ([]Finding, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		return AuditBytes(filepath.ToSlash(target), data, opts)
	}

	var all []Finding
	err = filepath.WalkDir(target, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(target, p)
		findings, err := AuditBytes(filepath.ToSlash(rel), data, opts)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		all = append(all, findings...)
		return nil
	})
	return all, err
}

// AuditReader audits a stream of one or more YAML/JSON Kubernetes manifests.
func AuditReader(displayPath string, r io.Reader, opts Options) ([]Finding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return AuditBytes(displayPath, data, opts)
}

// AuditBytes parses one or more Kubernetes manifest documents and returns all findings.
func AuditBytes(displayPath string, data []byte, opts Options) ([]Finding, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var findings []Finding

	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		if doc.Kind == 0 || len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		if root.Kind != yaml.MappingNode {
			continue
		}
		findings = append(findings, auditObject(displayPath, root, opts)...)
	}

	return findings, nil
}

func auditObject(file string, obj *yaml.Node, opts Options) []Finding {
	kind := strField(obj, "kind")
	if kind == "" {
		return nil
	}

	if kind == "List" || strings.HasSuffix(kind, "List") {
		items := mapField(obj, "items")
		if items != nil && items.Kind == yaml.SequenceNode {
			var out []Finding
			for _, item := range items.Content {
				if item.Kind == yaml.MappingNode {
					out = append(out, auditObject(file, item, opts)...)
				}
			}
			return out
		}
		return nil
	}

	meta := mapField(obj, "metadata")
	name := strField(meta, "name")
	ns := strField(meta, "namespace")
	res := name
	if res == "" {
		res = "<unnamed>"
	}
	if ns != "" {
		res = ns + "/" + res
	}

	var raw []Finding
	switch kind {
	case "ClusterRole", "Role":
		raw = auditRole(file, kind, res, obj)
	case "ClusterRoleBinding", "RoleBinding":
		raw = auditBinding(file, kind, res, obj)
	case "ServiceAccount":
		raw = auditServiceAccount(file, kind, res, obj)
	case "NetworkPolicy":
		raw = auditNetworkPolicy(file, kind, res, obj)
	case "Pod":
		if spec := mapField(obj, "spec"); spec != nil {
			raw = auditPodSpec(file, kind, res, spec)
		}
	case "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job":
		if podSpec := nestedMap(obj, "spec", "template", "spec"); podSpec != nil {
			raw = auditPodSpec(file, kind, res, podSpec)
		}
	case "CronJob":
		if podSpec := nestedMap(obj, "spec", "jobTemplate", "spec", "template", "spec"); podSpec != nil {
			raw = auditPodSpec(file, kind, res, podSpec)
		}
	}

	if len(opts.IgnoreRules) == 0 {
		return raw
	}
	filtered := make([]Finding, 0, len(raw))
	for _, f := range raw {
		if !opts.IgnoreRules[strings.ToUpper(f.RuleID)] {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

func auditRole(file, kind, res string, obj *yaml.Node) []Finding {
	rules := mapField(obj, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return nil
	}

	var findings []Finding
	isCluster := kind == "ClusterRole"

	for _, rule := range rules.Content {
		if rule.Kind != yaml.MappingNode {
			continue
		}
		line := rule.Line
		verbs := strSliceField(rule, "verbs")
		resources := strSliceField(rule, "resources")
		apiGroups := strSliceField(rule, "apiGroups")

		hasWildcardVerb := containsAny(verbs, "*")
		hasWildcardRes := containsAny(resources, "*")
		hasWildcardGroup := containsAny(apiGroups, "*")

		if hasWildcardVerb && hasWildcardRes {
			sev := SeverityHigh
			if isCluster || hasWildcardGroup {
				sev = SeverityCritical
			}
			findings = append(findings, Finding{
				RuleID:      "KRA002",
				Severity:    sev,
				File:        file,
				Line:        line,
				Kind:        kind,
				Resource:    res,
				Message:     "RBAC rule grants wildcard verbs ('*') on wildcard resources ('*')",
				Remediation: "Replace wildcards with explicit apiGroups, resources, and least-privilege verbs.",
			})
			continue
		}

		if containsAny(verbs, "bind", "escalate", "impersonate") {
			findings = append(findings, Finding{
				RuleID:      "KRA003",
				Severity:    SeverityHigh,
				File:        file,
				Line:        line,
				Kind:        kind,
				Resource:    res,
				Message:     fmt.Sprintf("RBAC rule grants privilege-escalation verb(s) %v on %v", intersect(verbs, "bind", "escalate", "impersonate"), resources),
				Remediation: "Remove bind/escalate/impersonate unless strictly required for break-glass cluster administrators.",
			})
		}

		if (containsAny(resources, "secrets", "*") && containsAny(verbs, "get", "list", "watch", "*")) ||
			(containsAny(resources, "serviceaccounts/token", "tokenrequests") && containsAny(verbs, "create", "*")) {
			sev := SeverityMedium
			if isCluster {
				sev = SeverityHigh
			}
			findings = append(findings, Finding{
				RuleID:      "KRA004",
				Severity:    sev,
				File:        file,
				Line:        line,
				Kind:        kind,
				Resource:    res,
				Message:     fmt.Sprintf("RBAC rule grants credential/token access (%v on %v)", verbs, resources),
				Remediation: "Scope secret access to specific resourceNames inside a dedicated Role, or use projected volumes / external secret stores.",
			})
		}

		if (containsAny(resources, "pods/exec", "pods/attach", "pods/portforward") && containsAny(verbs, "create", "get", "*")) ||
			(containsAny(resources, "mutatingwebhookconfigurations", "validatingwebhookconfigurations") && containsAny(verbs, "create", "update", "patch", "*")) {
			findings = append(findings, Finding{
				RuleID:      "KRA005",
				Severity:    SeverityHigh,
				File:        file,
				Line:        line,
				Kind:        kind,
				Resource:    res,
				Message:     fmt.Sprintf("RBAC rule permits pod exec/attach or admission webhook mutation (%v on %v)", verbs, resources),
				Remediation: "Restrict pods/exec and admission webhook write access to dedicated platform controllers.",
			})
		}
	}

	return findings
}

func auditBinding(file, kind, res string, obj *yaml.Node) []Finding {
	var findings []Finding
	roleRef := mapField(obj, "roleRef")
	roleName := strField(roleRef, "name")
	subjects := mapField(obj, "subjects")

	if roleName == "cluster-admin" {
		line := obj.Line
		if roleRef != nil && roleRef.Line > 0 {
			line = roleRef.Line
		}
		findings = append(findings, Finding{
			RuleID:      "KRA001",
			Severity:    SeverityCritical,
			File:        file,
			Line:        line,
			Kind:        kind,
			Resource:    res,
			Message:     "binding grants built-in 'cluster-admin' ClusterRole",
			Remediation: "Replace cluster-admin with a scoped custom Role/ClusterRole matching exact controller requirements.",
		})
	}

	if subjects != nil && subjects.Kind == yaml.SequenceNode {
		for _, subj := range subjects.Content {
			if subj.Kind != yaml.MappingNode {
				continue
			}
			subjName := strField(subj, "name")
			if broadGroups[subjName] {
				sev := SeverityHigh
				if roleName == "cluster-admin" || subjName == "system:unauthenticated" || subjName == "system:anonymous" {
					sev = SeverityCritical
				}
				findings = append(findings, Finding{
					RuleID:      "KRA006",
					Severity:    sev,
					File:        file,
					Line:        subj.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("binding grants role %q to broad subject %q", roleName, subjName),
					Remediation: "Bind permissions to explicit ServiceAccounts or narrow OIDC groups instead of cluster-wide built-in groups.",
				})
			}
		}
	}

	return findings
}

func auditPodSpec(file, kind, res string, spec *yaml.Node) []Finding {
	var findings []Finding

	for _, field := range []string{"hostPID", "hostIPC", "hostNetwork"} {
		if node := mapField(spec, field); node != nil && strings.EqualFold(node.Value, "true") {
			findings = append(findings, Finding{
				RuleID:      "KRA102",
				Severity:    SeverityHigh,
				File:        file,
				Line:        node.Line,
				Kind:        kind,
				Resource:    res,
				Message:     fmt.Sprintf("pod spec enables %s: true", field),
				Remediation: fmt.Sprintf("Disable %s unless the workload is a vetted node-level daemon.", field),
			})
		}
	}

	if vols := mapField(spec, "volumes"); vols != nil && vols.Kind == yaml.SequenceNode {
		for _, v := range vols.Content {
			if hp := mapField(v, "hostPath"); hp != nil {
				p := strField(hp, "path")
				sev := SeverityMedium
				if isSensitiveHostPath(p) {
					sev = SeverityCritical
				}
				findings = append(findings, Finding{
					RuleID:      "KRA103",
					Severity:    sev,
					File:        file,
					Line:        hp.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("pod mounts hostPath volume %q", p),
					Remediation: "Use emptyDir, ConfigMap, CSI, or PersistentVolumeClaim instead of hostPath mounts.",
				})
			}
		}
	}

	automount := mapField(spec, "automountServiceAccountToken")
	if automount == nil || !strings.EqualFold(automount.Value, "false") {
		line := spec.Line
		if automount != nil && automount.Line > 0 {
			line = automount.Line
		}
		findings = append(findings, Finding{
			RuleID:      "KRA106",
			Severity:    SeverityLow,
			File:        file,
			Line:        line,
			Kind:        kind,
			Resource:    res,
			Message:     "workload does not set automountServiceAccountToken: false",
			Remediation: "Set automountServiceAccountToken: false on workloads that do not call the Kubernetes API.",
		})
	}

	podSec := mapField(spec, "securityContext")
	podRunAsNonRoot := boolField(podSec, "runAsNonRoot")

	for _, listKey := range []string{"containers", "initContainers", "ephemeralContainers"} {
		list := mapField(spec, listKey)
		if list == nil || list.Kind != yaml.SequenceNode {
			continue
		}
		for _, c := range list.Content {
			if c.Kind != yaml.MappingNode {
				continue
			}
			cName := strField(c, "name")
			if cName == "" {
				cName = "<unnamed-container>"
			}
			sc := mapField(c, "securityContext")
			if sc == nil {
				findings = append(findings, Finding{
					RuleID:      "KRA107",
					Severity:    SeverityMedium,
					File:        file,
					Line:        c.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("container %q omits securityContext (readOnlyRootFilesystem and capabilities.drop: [ALL])", cName),
					Remediation: "Set readOnlyRootFilesystem: true and capabilities.drop: [\"ALL\"] in container securityContext.",
				})
				continue
			}

			if !boolField(sc, "readOnlyRootFilesystem") || !dropsAllCaps(sc) {
				findings = append(findings, Finding{
					RuleID:      "KRA107",
					Severity:    SeverityMedium,
					File:        file,
					Line:        sc.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("container %q does not enforce both readOnlyRootFilesystem: true and capabilities.drop: [ALL]", cName),
					Remediation: "Set readOnlyRootFilesystem: true and drop ALL Linux capabilities in container securityContext.",
				})
			}

			if priv := mapField(sc, "privileged"); priv != nil && strings.EqualFold(priv.Value, "true") {
				findings = append(findings, Finding{
					RuleID:      "KRA101",
					Severity:    SeverityCritical,
					File:        file,
					Line:        priv.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("container %q runs with securityContext.privileged: true", cName),
					Remediation: "Remove privileged: true and grant only minimal Linux capabilities if strictly needed.",
				})
			}

			if caps := nestedMap(sc, "capabilities", "add"); caps != nil && caps.Kind == yaml.SequenceNode {
				var bad []string
				for _, capNode := range caps.Content {
					cUpper := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capNode.Value)), "CAP_")
					if dangerousCaps[cUpper] {
						bad = append(bad, capNode.Value)
					}
				}
				if len(bad) > 0 {
					findings = append(findings, Finding{
						RuleID:      "KRA104",
						Severity:    SeverityHigh,
						File:        file,
						Line:        caps.Line,
						Kind:        kind,
						Resource:    res,
						Message:     fmt.Sprintf("container %q adds dangerous Linux capabilities: %v", cName, bad),
						Remediation: "Drop ALL capabilities and add back only minimal unprivileged capabilities.",
					})
				}
			}

			if ape := mapField(sc, "allowPrivilegeEscalation"); ape != nil && strings.EqualFold(ape.Value, "true") {
				findings = append(findings, Finding{
					RuleID:      "KRA105",
					Severity:    SeverityMedium,
					File:        file,
					Line:        ape.Line,
					Kind:        kind,
					Resource:    res,
					Message:     fmt.Sprintf("container %q sets allowPrivilegeEscalation: true", cName),
					Remediation: "Set allowPrivilegeEscalation: false in container securityContext.",
				})
			}

			if runAsUser := mapField(sc, "runAsUser"); runAsUser != nil && strings.TrimSpace(runAsUser.Value) == "0" {
				cNonRoot := boolField(sc, "runAsNonRoot")
				if !cNonRoot && !podRunAsNonRoot {
					findings = append(findings, Finding{
						RuleID:      "KRA105",
						Severity:    SeverityMedium,
						File:        file,
						Line:        runAsUser.Line,
						Kind:        kind,
						Resource:    res,
						Message:     fmt.Sprintf("container %q explicitly runs as root (runAsUser: 0)", cName),
						Remediation: "Set runAsNonRoot: true and a non-zero UID (e.g. runAsUser: 65532).",
					})
				}
			}
		}
	}

	return findings
}

func auditServiceAccount(file, kind, res string, obj *yaml.Node) []Finding {
	automount := mapField(obj, "automountServiceAccountToken")
	if automount != nil && strings.EqualFold(strings.TrimSpace(automount.Value), "false") {
		return nil
	}
	sev := SeverityLow
	msg := "ServiceAccount does not explicitly disable automountServiceAccountToken"
	line := obj.Line
	if automount != nil {
		line = automount.Line
		if strings.EqualFold(strings.TrimSpace(automount.Value), "true") {
			sev = SeverityMedium
			msg = "ServiceAccount explicitly sets automountServiceAccountToken: true"
		}
	}
	return []Finding{{
		RuleID:      "KRA007",
		Severity:    sev,
		File:        file,
		Line:        line,
		Kind:        kind,
		Resource:    res,
		Message:     msg,
		Remediation: "Set automountServiceAccountToken: false on ServiceAccounts that do not require Kubernetes API credentials.",
	}}
}

func auditNetworkPolicy(file, kind, res string, obj *yaml.Node) []Finding {
	spec := mapField(obj, "spec")
	if spec == nil {
		return nil
	}
	var findings []Finding
	if ingress := mapField(spec, "ingress"); ingress != nil && ingress.Kind == yaml.SequenceNode {
		for _, rule := range ingress.Content {
			if rule.Kind != yaml.MappingNode {
				continue
			}
			from := mapField(rule, "from")
			if from == nil || len(from.Content) == 0 || hasEmptyMapping(from) {
				findings = append(findings, Finding{
					RuleID:      "KRA108",
					Severity:    SeverityHigh,
					File:        file,
					Line:        rule.Line,
					Kind:        kind,
					Resource:    res,
					Message:     "NetworkPolicy ingress rule permits traffic from all sources (empty/wildcard 'from')",
					Remediation: "Restrict ingress rules to explicit podSelector, namespaceSelector, or ipBlock peers.",
				})
			}
		}
	}
	if egress := mapField(spec, "egress"); egress != nil && egress.Kind == yaml.SequenceNode {
		for _, rule := range egress.Content {
			if rule.Kind != yaml.MappingNode {
				continue
			}
			to := mapField(rule, "to")
			if to == nil || len(to.Content) == 0 || hasEmptyMapping(to) {
				findings = append(findings, Finding{
					RuleID:      "KRA108",
					Severity:    SeverityHigh,
					File:        file,
					Line:        rule.Line,
					Kind:        kind,
					Resource:    res,
					Message:     "NetworkPolicy egress rule permits traffic to all destinations (empty/wildcard 'to')",
					Remediation: "Restrict egress rules to explicit podSelector, namespaceSelector, or ipBlock peers.",
				})
			}
		}
	}
	return findings
}

func dropsAllCaps(sc *yaml.Node) bool {
	drop := nestedMap(sc, "capabilities", "drop")
	if drop == nil || drop.Kind != yaml.SequenceNode {
		return false
	}
	for _, n := range drop.Content {
		if strings.EqualFold(strings.TrimSpace(n.Value), "ALL") {
			return true
		}
	}
	return false
}

func hasEmptyMapping(seq *yaml.Node) bool {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range seq.Content {
		if item.Kind == yaml.MappingNode && len(item.Content) == 0 {
			return true
		}
	}
	return false
}

func isSensitiveHostPath(raw string) bool {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "/" {
		return true
	}
	cleaned = strings.TrimRight(cleaned, "/")
	for _, s := range sensitiveHostPaths {
		if cleaned == s || strings.HasPrefix(cleaned, s+"/") {
			return true
		}
	}
	return false
}

func mapField(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func nestedMap(n *yaml.Node, keys ...string) *yaml.Node {
	cur := n
	for _, k := range keys {
		cur = mapField(cur, k)
		if cur == nil {
			return nil
		}
	}
	return cur
}

func strField(n *yaml.Node, key string) string {
	v := mapField(n, key)
	if v == nil || v.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.TrimSpace(v.Value)
}

func boolField(n *yaml.Node, key string) bool {
	v := mapField(n, key)
	return v != nil && v.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(v.Value), "true")
}

func strSliceField(n *yaml.Node, key string) []string {
	v := mapField(n, key)
	if v == nil || v.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]string, 0, len(v.Content))
	for _, item := range v.Content {
		if item.Kind == yaml.ScalarNode {
			out = append(out, strings.TrimSpace(item.Value))
		}
	}
	return out
}

func containsAny(haystack []string, needles ...string) bool {
	for _, h := range haystack {
		for _, needle := range needles {
			if strings.EqualFold(h, needle) {
				return true
			}
		}
	}
	return false
}

func intersect(haystack []string, needles ...string) []string {
	var out []string
	for _, h := range haystack {
		for _, needle := range needles {
			if strings.EqualFold(h, needle) {
				out = append(out, h)
			}
		}
	}
	return out
}
