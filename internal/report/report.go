package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/rules"
)

// Document is a complete scan report.
type Document struct {
	Findings []rules.Finding `json:"findings"`
	Fixes    []Fix           `json:"fixes,omitempty"`
}

// Fix is a proposed trust-policy change.
type Fix struct {
	RoleARN string `json:"role_arn"`
	Diff    string `json:"diff"`
	Note    string `json:"note,omitempty"`
}

// WriteText writes a human-readable report.
func WriteText(w io.Writer, doc Document) error {
	findings := append([]rules.Finding(nil), doc.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i]) > severityRank(findings[j])
	})
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "no findings")
		return err
	}
	for _, finding := range findings {
		class := finding.PermissionClass
		if class == "" {
			class = "unknown"
		}
		if _, err := fmt.Fprintf(w, "%s %s %s %s\n  %s\n", finding.RuleID, finding.Severity, finding.Match, class, finding.Description); err != nil {
			return err
		}
		if finding.RoleARN != "" {
			if _, err := fmt.Fprintf(w, "  role: %s\n", finding.RoleARN); err != nil {
				return err
			}
		}
		if finding.Workflow != "" {
			if _, err := fmt.Fprintf(w, "  path: %s %s\n", finding.Workflow, finding.Job); err != nil {
				return err
			}
		}
		if finding.Reason != "" {
			if _, err := fmt.Fprintf(w, "  reason: %s\n", finding.Reason); err != nil {
				return err
			}
		}
		if finding.Fix != "" {
			if _, err := fmt.Fprintf(w, "  fix: %s\n", finding.Fix); err != nil {
				return err
			}
		}
	}
	for _, fix := range doc.Fixes {
		if _, err := fmt.Fprintf(w, "\nproposed fix for %s\n%s\n", fix.RoleARN, fix.Diff); err != nil {
			return err
		}
	}
	return nil
}

// WriteJSON writes the report as JSON.
func WriteJSON(w io.Writer, doc Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func severityRank(finding rules.Finding) int {
	switch finding.Severity {
	case rules.SeverityHigh:
		return 4
	case rules.SeverityMedium:
		return 3
	case rules.SeverityLow:
		return 2
	default:
		return 1
	}
}

func sarifLevel(finding rules.Finding) string {
	if finding.Match == "unknown" {
		return "note"
	}
	switch finding.Severity {
	case rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func workflowURI(path string) string {
	if path == "" {
		return ".github/workflows/unknown.yml"
	}
	if strings.HasPrefix(path, ".github/") {
		return path
	}
	return path
}
