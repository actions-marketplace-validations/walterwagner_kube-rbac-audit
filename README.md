# kube-rbac-audit

[![CI](https://github.com/walterwagner/kube-rbac-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/walterwagner/kube-rbac-audit/actions/workflows/ci.yml)
[![CodeQL](https://github.com/walterwagner/kube-rbac-audit/actions/workflows/codeql.yml/badge.svg)](https://github.com/walterwagner/kube-rbac-audit/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/walterwagner/kube-rbac-audit)](https://github.com/walterwagner/kube-rbac-audit/releases)
[![Go Version](https://img.shields.io/github/go-mod/go-version/walterwagner/kube-rbac-audit)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fast, static Go CLI and GitHub Action for auditing Kubernetes YAML/JSON manifests, Helm renders, and Kustomize outputs for **RBAC privilege-escalation paths** and **Pod Security boundary violations**.

Preserves exact YAML line numbers and outputs **text**, **JSON**, **Markdown**, or **SARIF v2.1.0** for GitHub Code Scanning.

## Rules

| Rule | Severity | What It Detects |
| --- | --- | --- |
| `KRA001` | Critical | `RoleBinding` / `ClusterRoleBinding` referencing `cluster-admin` |
| `KRA002` | Critical / High | Wildcard verbs (`*`) on wildcard resources (`*`) in `ClusterRole` / `Role` |
| `KRA003` | High | RBAC escalation verbs (`bind`, `escalate`, `impersonate`) |
| `KRA004` | High / Medium | Cluster or namespace `secrets` read access or `serviceaccounts/token` minting |
| `KRA005` | High | `pods/exec`, `pods/attach`, `pods/portforward`, or admission webhook mutation |
| `KRA006` | Critical / High | Bindings to broad groups (`system:unauthenticated`, `system:authenticated`, `system:anonymous`, `system:serviceaccounts`) |
| `KRA007` | Medium / Low | `ServiceAccount` enabling or omitting `automountServiceAccountToken: false` |
| `KRA101` | Critical | Containers running with `securityContext.privileged: true` |
| `KRA102` | High | Host namespace sharing (`hostPID`, `hostIPC`, `hostNetwork`) |
| `KRA103` | Critical / Medium | `hostPath` volume mounts (Critical for `/` and runtime/host system paths) |
| `KRA104` | High | Dangerous Linux capabilities (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `BPF`, etc.) |
| `KRA105` | Medium | `allowPrivilegeEscalation: true` or explicit `runAsUser: 0` without `runAsNonRoot: true` |
| `KRA106` | Low | Missing `automountServiceAccountToken: false` on workload pod specs |
| `KRA107` | Medium | Container missing `readOnlyRootFilesystem: true` or `capabilities.drop: ["ALL"]` |
| `KRA108` | High | `NetworkPolicy` allowing unrestricted wildcard ingress or egress |

## Installation

```bash
go install github.com/walterwagner/kube-rbac-audit/cmd/kube-rbac-audit@latest
```

Or download pre-built binaries + SHA-256 checksums from [Releases](https://github.com/walterwagner/kube-rbac-audit/releases).

## Usage

```bash
# Audit a directory of Kubernetes manifests
kube-rbac-audit ./deploy/

# Pipe Helm or Kustomize output via stdin
helm template my-release ./chart | kube-rbac-audit -fail-on high -

# Emit Markdown summary table for GitHub Step Summary or PR comments
kube-rbac-audit -format markdown ./deploy/ >> "$GITHUB_STEP_SUMMARY"

# Generate SARIF v2.1.0 for GitHub Code Scanning
kube-rbac-audit -format sarif -ignore KRA106 ./deploy/ > kube-rbac.sarif

# Try against included fixtures
kube-rbac-audit -fail-on low testdata/hardened-manifests.yaml
kube-rbac-audit testdata/insecure-manifests.yaml
```

Exit codes:
- `0`: no findings at or above `-fail-on`
- `1`: one or more findings at or above `-fail-on`
- `2`: usage, I/O, or YAML parse error

## GitHub Actions

```yaml
- uses: walterwagner/kube-rbac-audit@v0.2.0
  with:
    path: ./k8s
    format: sarif
    fail-on: high
    ignore: KRA106
    sarif-file: kube-rbac.sarif
```

## Development

```bash
go vet ./...
go test -race -count=1 -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
