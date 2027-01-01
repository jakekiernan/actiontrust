package report

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/jakekiernan/actiontrust/internal/graph"
	"github.com/jakekiernan/actiontrust/internal/rules"
)

// BaselineDiff is the comparison of a scan against a stored SARIF baseline.
type BaselineDiff struct {
	Findings []rules.Finding
	New      int
	Worsened int
}

type baselineIndex struct {
	byFingerprint map[string]baselineResult
	byFallback    map[string]baselineResult
}

type baselineResult struct {
	level      string
	severity   string
	match      string
	permission string
}

// ReadBaseline loads a SARIF file produced by actiontrust or another SARIF
// writer that kept ruleId, level, message, and optional fingerprints.
func ReadBaseline(path string) (baselineIndex, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return baselineIndex{}, err
	}
	if err = ValidateSARIF(data); err != nil {
		return baselineIndex{}, fmt.Errorf("baseline sarif: %w", err)
	}
	var log sarifLog
	if err = json.Unmarshal(data, &log); err != nil {
		return baselineIndex{}, fmt.Errorf("baseline sarif: %w", err)
	}
	idx := baselineIndex{
		byFingerprint: map[string]baselineResult{},
		byFallback:    map[string]baselineResult{},
	}
	for _, run := range log.Runs {
		for _, result := range run.Results {
			entry := baselineResult{level: result.Level}
			if result.Properties != nil {
				entry.severity = result.Properties.Severity
				entry.match = result.Properties.Match
				entry.permission = result.Properties.PermissionClass
			}
			if fp := result.PartialFingerprints[fingerprintKey]; fp != "" {
				idx.byFingerprint[fp] = entry
			}
			idx.byFallback[fallbackKey(result)] = entry
		}
	}
	return idx, nil
}

// DiffBaseline marks current findings as new, unchanged, or updated.
// A finding is worsened when its SARIF level, severity, permission class,
// or match result is stronger than the baseline record with the same identity.
func DiffBaseline(findings []rules.Finding, idx baselineIndex) BaselineDiff {
	out := BaselineDiff{Findings: make([]rules.Finding, len(findings))}
	for i, finding := range findings {
		current := resultFromFinding(finding)
		prev, ok := idx.byFingerprint[FindingFingerprint(finding)]
		if !ok {
			prev, ok = idx.byFallback[fallbackKey(current)]
		}
		switch {
		case !ok:
			finding.BaselineState = "new"
			out.New++
		case findingWorsened(finding, current.Level, prev):
			finding.BaselineState = "updated"
			out.Worsened++
		default:
			finding.BaselineState = "unchanged"
		}
		out.Findings[i] = finding
	}
	return out
}

func findingWorsened(finding rules.Finding, level string, prev baselineResult) bool {
	if levelRank(level) > levelRank(prev.level) {
		return true
	}
	if severityRankValue(finding.Severity) > severityRankValue(rules.Severity(prev.severity)) && prev.severity != "" {
		return true
	}
	if privilegeRank(finding.PermissionClass) > privilegeRank(graph.PrivilegeClass(prev.permission)) && prev.permission != "" {
		return true
	}
	if finding.Match == graph.MatchAllow && prev.match == string(graph.MatchUnknown) {
		return true
	}
	return false
}

func fallbackKey(result sarifResult) string {
	return result.RuleID + "\x1f" + result.Message.Text + "\x1f" + locationURI(result)
}

func levelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}

func severityRankValue(sev rules.Severity) int {
	switch sev {
	case rules.SeverityHigh:
		return 4
	case rules.SeverityMedium:
		return 3
	case rules.SeverityLow:
		return 2
	case rules.SeverityInfo:
		return 1
	default:
		return 0
	}
}

func privilegeRank(class graph.PrivilegeClass) int {
	switch class {
	case graph.PrivilegeAdmin:
		return 3
	case graph.PrivilegeWrite:
		return 2
	case graph.PrivilegeRead:
		return 1
	default:
		return 0
	}
}
