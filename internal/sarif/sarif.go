package sarif

import (
	"encoding/json"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/walterwagner/kube-rbac-audit/internal/audit"
)

const schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

// Log represents a SARIF v2.1.0 log document compatible with GitHub Code Scanning.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules,omitempty"`
}

type Rule struct {
	ID               string  `json:"id"`
	ShortDescription Message `json:"shortDescription"`
}

type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
}

type Message struct {
	Text string `json:"text"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

// Write serializes audit findings as SARIF v2.1.0 JSON.
func Write(w io.Writer, toolVersion string, findings []audit.Finding) error {
	seenRules := make(map[string]struct{})
	results := make([]Result, 0, len(findings))

	for _, f := range findings {
		seenRules[f.RuleID] = struct{}{}
		level := "note"
		switch f.Severity {
		case audit.SeverityCritical, audit.SeverityHigh:
			level = "error"
		case audit.SeverityMedium:
			level = "warning"
		}
		uri := strings.ReplaceAll(filepath.ToSlash(f.File), "\\", "/")
		loc := Location{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: uri},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &Region{StartLine: f.Line}
		}
		results = append(results, Result{
			RuleID:    f.RuleID,
			Level:     level,
			Message:   Message{Text: f.Kind + "/" + f.Resource + ": " + f.Message + " Remediation: " + f.Remediation},
			Locations: []Location{loc},
		})
	}

	ids := make([]string, 0, len(seenRules))
	for id := range seenRules {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	rules := make([]Rule, 0, len(ids))
	for _, id := range ids {
		desc := audit.RuleCatalog[id]
		if desc == "" {
			desc = id
		}
		rules = append(rules, Rule{
			ID:               id,
			ShortDescription: Message{Text: desc},
		})
	}

	doc := Log{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []Run{{
			Tool: Tool{
				Driver: Driver{
					Name:           "kube-rbac-audit",
					Version:        toolVersion,
					InformationURI: "https://github.com/walterwagner/kube-rbac-audit",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
