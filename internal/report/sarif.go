package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jakekiernan/actiontrust/internal/rules"
)

//go:embed schema/sarif-schema-2.1.0.json
var sarifSchema []byte

const fingerprintKey = "actiontrust/v1"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	HelpURI          string       `json:"helpUri,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Properties          *sarifProperties  `json:"properties,omitempty"`
}

type sarifProperties struct {
	Severity        string `json:"severity,omitempty"`
	Match           string `json:"match,omitempty"`
	PermissionClass string `json:"permissionClass,omitempty"`
	Repository      string `json:"repository,omitempty"`
	RoleARN         string `json:"roleArn,omitempty"`
	Job             string `json:"job,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// WriteSARIF writes SARIF 2.1.0 and validates it against the OASIS schema.
func WriteSARIF(w io.Writer, doc Document) error {
	log := buildSARIF(doc)
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err = ValidateSARIF(data); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func buildSARIF(doc Document) sarifLog {
	rulesByID := map[string]sarifRule{}
	results := []sarifResult{}
	for _, finding := range doc.Findings {
		if _, ok := rulesByID[finding.RuleID]; !ok {
			rulesByID[finding.RuleID] = sarifRule{
				ID:               finding.RuleID,
				ShortDescription: sarifMessage{Text: finding.Description},
			}
		}
		results = append(results, resultFromFinding(finding))
	}
	sort.Slice(results, func(i, j int) bool {
		return resultLess(results[i], results[j])
	})
	rules := []sarifRule{}
	for _, rule := range rulesByID {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})
	return sarifLog{
		Schema:  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "actiontrust",
				InformationURI: "https://github.com/jakekiernan/actiontrust",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
}

func resultFromFinding(finding rules.Finding) sarifResult {
	result := sarifResult{
		RuleID:  finding.RuleID,
		Level:   sarifLevel(finding),
		Message: sarifMessage{Text: finding.Description},
		PartialFingerprints: map[string]string{
			fingerprintKey: FindingFingerprint(finding),
		},
		BaselineState: finding.BaselineState,
		Properties: &sarifProperties{
			Severity:        string(finding.Severity),
			Match:           string(finding.Match),
			PermissionClass: string(finding.PermissionClass),
			Repository:      finding.Repository,
			RoleARN:         finding.RoleARN,
			Job:             finding.Job,
		},
	}
	if uri := resultURI(finding); uri != "" {
		result.Locations = []sarifLocation{{
			PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: uri},
			},
		}}
	}
	return result
}

func resultURI(finding rules.Finding) string {
	path := workflowURI(finding.Workflow)
	if finding.Workflow == "" && finding.Repository == "" {
		return ""
	}
	if finding.Repository != "" && finding.Workflow != "" {
		return finding.Repository + "/" + path
	}
	if finding.Workflow != "" {
		return path
	}
	return finding.Repository
}

func resultLess(a, b sarifResult) bool {
	if a.RuleID != b.RuleID {
		return a.RuleID < b.RuleID
	}
	af, bf := a.PartialFingerprints[fingerprintKey], b.PartialFingerprints[fingerprintKey]
	if af != bf {
		return af < bf
	}
	if a.Message.Text != b.Message.Text {
		return a.Message.Text < b.Message.Text
	}
	return locationURI(a) < locationURI(b)
}

func locationURI(result sarifResult) string {
	if len(result.Locations) == 0 {
		return ""
	}
	return result.Locations[0].PhysicalLocation.ArtifactLocation.URI
}

// FindingFingerprint is the stable identity used to match SARIF results
// against a baseline. Severity is omitted so a later rank change is visible
// as a worsened result rather than a different finding.
func FindingFingerprint(finding rules.Finding) string {
	return strings.Join([]string{
		finding.RuleID,
		finding.Repository,
		finding.RoleARN,
		finding.Workflow,
		finding.Job,
		finding.Evidence,
		finding.Reason,
		finding.Description,
	}, "\x1f")
}

// ValidateSARIF checks a SARIF document against the vendored 2.1.0 schema.
func ValidateSARIF(data []byte) error {
	compiler := jsonschema.NewCompiler()
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(sarifSchema))
	if err != nil {
		return err
	}
	if err = compiler.AddResource("sarif-schema-2.1.0.json", schemaDoc); err != nil {
		return err
	}
	schema, err := compiler.Compile("sarif-schema-2.1.0.json")
	if err != nil {
		return err
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := schema.Validate(instance); err != nil {
		return fmt.Errorf("sarif schema: %w", err)
	}
	return nil
}
