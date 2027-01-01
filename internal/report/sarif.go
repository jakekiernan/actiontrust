package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schema/sarif-schema-2.1.0.json
var sarifSchema []byte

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
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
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
		result := sarifResult{
			RuleID:  finding.RuleID,
			Level:   sarifLevel(finding),
			Message: sarifMessage{Text: finding.Description},
		}
		if finding.Workflow != "" {
			result.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: workflowURI(finding.Workflow)},
				},
			}}
		}
		results = append(results, result)
	}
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
