package collect

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

const maxWorkflowBytes = 1 << 20

type rawWorkflow struct {
	Name        string            `yaml:"name"`
	On          yaml.Node         `yaml:"on"`
	Permissions yaml.Node         `yaml:"permissions"`
	Jobs        map[string]rawJob `yaml:"jobs"`
}

type rawJob struct {
	Permissions yaml.Node `yaml:"permissions"`
	Environment yaml.Node `yaml:"environment"`
	If          string    `yaml:"if"`
	Uses        string    `yaml:"uses"`
	Needs       yaml.Node `yaml:"needs"`
	Steps       []rawStep `yaml:"steps"`
}

type rawStep struct {
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
}

func parseWorkflow(path string, data []byte) (graph.Workflow, error) {
	if len(data) > maxWorkflowBytes {
		return graph.Workflow{}, fmt.Errorf("%s exceeds %d bytes", path, maxWorkflowBytes)
	}
	var raw rawWorkflow
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return graph.Workflow{}, fmt.Errorf("decode workflow %s: %w", path, err)
	}
	wf := graph.Workflow{
		Path:        path,
		Name:        raw.Name,
		Triggers:    parseTriggers(raw.On),
		Permissions: parsePermissions(raw.Permissions),
	}
	for id, job := range raw.Jobs {
		wf.Jobs = append(wf.Jobs, parseJob(id, job))
	}
	return wf, nil
}

func parseJob(id string, raw rawJob) graph.Job {
	job := graph.Job{
		ID:          id,
		Permissions: parsePermissions(raw.Permissions),
		If:          raw.If,
		Uses:        raw.Uses,
		Needs:       stringListNode(raw.Needs),
	}
	env, unknown := environmentName(raw.Environment)
	job.Environment = env
	job.EnvironmentUnknown = unknown
	job.Audience, job.AudienceKnown, job.RoleARN, job.ChecksOutUntrusted = inspectSteps(raw.Steps)
	return job
}

func inspectSteps(steps []rawStep) (audience string, audienceKnown bool, roleARN string, untrusted bool) {
	audienceKnown = true
	for _, step := range steps {
		uses := step.Uses
		if strings.HasPrefix(uses, "aws-actions/configure-aws-credentials@") {
			if v, ok := step.With["audience"].(string); ok && v != "" {
				audience = v
			} else {
				audience = "sts.amazonaws.com"
			}
			if v, ok := step.With["role-to-assume"].(string); ok {
				roleARN = v
			}
		}
		if strings.HasPrefix(uses, "actions/checkout@") {
			ref, _ := step.With["ref"].(string)
			if strings.Contains(ref, "github.event.pull_request.head") || strings.Contains(ref, "github.event.workflow_run.head") {
				untrusted = true
			}
		}
		if run, ok := step.With["script"].(string); ok && strings.Contains(run, "github.event") {
			untrusted = true
		}
	}
	if audience == "" {
		audienceKnown = false
	}
	return audience, audienceKnown, roleARN, untrusted
}

func parseTriggers(node yaml.Node) []graph.Trigger {
	node = deref(node)
	if node.Kind == 0 {
		return nil
	}
	switch node.Kind {
	case yaml.ScalarNode:
		return []graph.Trigger{{Event: node.Value}}
	case yaml.SequenceNode:
		var out []graph.Trigger
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				out = append(out, graph.Trigger{Event: item.Value})
			}
		}
		return out
	case yaml.MappingNode:
		var out []graph.Trigger
		for i := 0; i+1 < len(node.Content); i += 2 {
			event := node.Content[i].Value
			trigger := graph.Trigger{Event: event}
			fillTriggerFilters(&trigger, deref(*node.Content[i+1]))
			out = append(out, trigger)
		}
		return out
	default:
		return nil
	}
}

func fillTriggerFilters(trigger *graph.Trigger, node yaml.Node) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		values := stringListNode(*node.Content[i+1])
		switch key {
		case "branches":
			trigger.Branches = values
		case "branches-ignore":
			trigger.BranchesIgnore = values
		case "tags":
			trigger.Tags = values
		case "tags-ignore":
			trigger.TagsIgnore = values
		case "workflows":
			trigger.Workflows = values
		case "types":
			trigger.Types = values
		}
	}
}

func parsePermissions(node yaml.Node) graph.Permissions {
	node = deref(node)
	if node.Kind == 0 {
		return graph.Permissions{}
	}
	if node.Kind == yaml.ScalarNode {
		if strings.Contains(node.Value, "${{") {
			return graph.Permissions{Unknown: true, Reason: "permissions is an expression"}
		}
		return graph.Permissions{Set: true, All: node.Value}
	}
	if node.Kind != yaml.MappingNode {
		return graph.Permissions{Unknown: true, Reason: "permissions is not a map"}
	}
	scopes := map[string]string{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1].Value
		if strings.Contains(value, "${{") {
			return graph.Permissions{Unknown: true, Reason: "permissions." + key + " is an expression"}
		}
		scopes[key] = value
	}
	return graph.Permissions{Set: true, Scopes: scopes}
}

func environmentName(node yaml.Node) (string, bool) {
	node = deref(node)
	if node.Kind == 0 {
		return "", false
	}
	if node.Kind == yaml.ScalarNode {
		if strings.Contains(node.Value, "${{") {
			return "", true
		}
		return node.Value, false
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "name" {
				value := node.Content[i+1].Value
				if strings.Contains(value, "${{") {
					return "", true
				}
				return value, false
			}
		}
	}
	return "", true
}

func stringListNode(node yaml.Node) []string {
	node = deref(node)
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Value == "" {
			return nil
		}
		return []string{node.Value}
	case yaml.SequenceNode:
		var out []string
		for _, item := range node.Content {
			if item.Kind == yaml.ScalarNode {
				out = append(out, item.Value)
			}
		}
		return out
	default:
		return nil
	}
}

func deref(node yaml.Node) yaml.Node {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		return *node.Alias
	}
	return node
}
