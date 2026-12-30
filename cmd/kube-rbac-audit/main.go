package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/walterwagner/kube-rbac-audit/internal/audit"
	"github.com/walterwagner/kube-rbac-audit/internal/sarif"
)

var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kube-rbac-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "text", "output format: text, json, or sarif")
	failOn := fs.String("fail-on", "high", "minimum severity that causes exit code 1: low, medium, high, or critical")
	ignore := fs.String("ignore", "", "comma-separated rule IDs to ignore (e.g. KRA106,KRA105)")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "kube-rbac-audit %s\n", version)
		return 0
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: kube-rbac-audit [flags] <file-or-dir|-> [...]")
		fs.PrintDefaults()
		return 2
	}

	threshold, err := audit.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}

	opts := audit.Options{IgnoreRules: make(map[string]bool)}
	for _, raw := range strings.Split(*ignore, ",") {
		if id := strings.ToUpper(strings.TrimSpace(raw)); id != "" {
			opts.IgnoreRules[id] = true
		}
	}

	var all []audit.Finding
	for _, target := range fs.Args() {
		var findings []audit.Finding
		if target == "-" {
			findings, err = audit.AuditReader("stdin.yaml", stdin, opts)
		} else {
			findings, err = audit.AuditPath(target, opts)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error auditing %s: %v\n", target, err)
			return 2
		}
		all = append(all, findings...)
	}

	switch *format {
	case "json":
		if all == nil {
			all = []audit.Finding{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(all); err != nil {
			fmt.Fprintf(stderr, "error encoding json: %v\n", err)
			return 2
		}
	case "sarif":
		if err := sarif.Write(stdout, version, all); err != nil {
			fmt.Fprintf(stderr, "error encoding sarif: %v\n", err)
			return 2
		}
	case "text":
		if len(all) == 0 {
			fmt.Fprintln(stdout, "OK: 0 RBAC or Pod Security issues found.")
		} else {
			for _, f := range all {
				if f.Line > 0 {
					fmt.Fprintf(stdout, "[%s] %s:%d (%s) %s/%s: %s\n", strings.ToUpper(string(f.Severity)), f.File, f.Line, f.RuleID, f.Kind, f.Resource, f.Message)
				} else {
					fmt.Fprintf(stdout, "[%s] %s (%s) %s/%s: %s\n", strings.ToUpper(string(f.Severity)), f.File, f.RuleID, f.Kind, f.Resource, f.Message)
				}
			}
		}
	default:
		fmt.Fprintf(stderr, "unsupported -format %q (use text, json, or sarif)\n", *format)
		return 2
	}

	minRank := audit.SeverityRank(threshold)
	for _, f := range all {
		if audit.SeverityRank(f.Severity) >= minRank {
			return 1
		}
	}
	return 0
}
