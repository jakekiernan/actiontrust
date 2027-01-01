package collect

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

type rawPolicy struct {
	Statement json.RawMessage `json:"Statement"`
}

type rawStatement struct {
	Sid          string          `json:"Sid"`
	Effect       string          `json:"Effect"`
	Principal    json.RawMessage `json:"Principal"`
	NotPrincipal json.RawMessage `json:"NotPrincipal"`
	Action       json.RawMessage `json:"Action"`
	NotAction    json.RawMessage `json:"NotAction"`
	Resource     json.RawMessage `json:"Resource"`
	NotResource  json.RawMessage `json:"NotResource"`
	Condition    json.RawMessage `json:"Condition"`
}

func parseTrustPolicy(raw json.RawMessage) (graph.TrustPolicy, error) {
	doc, err := decodePolicyDocument(raw)
	if err != nil {
		return graph.TrustPolicy{}, err
	}
	out := graph.TrustPolicy{}
	for _, stmt := range doc {
		conditions, err := parseConditions(stmt.Condition)
		if err != nil {
			return graph.TrustPolicy{}, err
		}
		out.Statements = append(out.Statements, graph.TrustStatement{
			Sid:           stmt.Sid,
			Effect:        stmt.Effect,
			Principals:    parsePrincipal(stmt.Principal),
			NotPrincipals: parsePrincipal(stmt.NotPrincipal),
			Actions:       stringOrList(stmt.Action),
			NotActions:    stringOrList(stmt.NotAction),
			Conditions:    conditions,
		})
	}
	return out, nil
}

func parsePermissionPolicy(raw json.RawMessage) (graph.PolicyDocument, error) {
	doc, err := decodePolicyDocument(raw)
	if err != nil {
		return graph.PolicyDocument{}, err
	}
	out := graph.PolicyDocument{}
	for _, stmt := range doc {
		out.Statements = append(out.Statements, graph.PermissionStatement{
			Sid:          stmt.Sid,
			Effect:       stmt.Effect,
			Actions:      stringOrList(stmt.Action),
			NotActions:   stringOrList(stmt.NotAction),
			Resources:    stringOrList(stmt.Resource),
			NotResources: stringOrList(stmt.NotResource),
		})
	}
	return out, nil
}

func decodePolicyDocument(raw json.RawMessage) ([]rawStatement, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil, fmt.Errorf("empty policy document")
	}
	if raw[0] == '"' {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, fmt.Errorf("decode policy string: %w", err)
		}
		raw = json.RawMessage(encoded)
	}

	var policy rawPolicy
	if err := json.Unmarshal(raw, &policy); err != nil {
		return nil, fmt.Errorf("decode policy document: %w", err)
	}
	if len(policy.Statement) == 0 || string(policy.Statement) == "null" {
		return nil, fmt.Errorf("policy document has no Statement")
	}
	if policy.Statement[0] == '[' {
		var stmts []rawStatement
		if err := json.Unmarshal(policy.Statement, &stmts); err != nil {
			return nil, fmt.Errorf("decode policy statements: %w", err)
		}
		return stmts, nil
	}
	var stmt rawStatement
	if err := json.Unmarshal(policy.Statement, &stmt); err != nil {
		return nil, fmt.Errorf("decode policy statement: %w", err)
	}
	return []rawStatement{stmt}, nil
}

func parsePrincipal(raw json.RawMessage) graph.Principal {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return graph.Principal{}
	}
	if raw[0] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err == nil && value == "*" {
			return graph.Principal{Wildcard: true}
		}
		return graph.Principal{}
	}
	var block map[string]json.RawMessage
	if err := json.Unmarshal(raw, &block); err != nil {
		return graph.Principal{}
	}
	return graph.Principal{
		Federated: stringOrList(block["Federated"]),
		AWS:       stringOrList(block["AWS"]),
		Service:   stringOrList(block["Service"]),
	}
}

func parseConditions(raw json.RawMessage) ([]graph.Condition, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var operators map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &operators); err != nil {
		return nil, fmt.Errorf("decode condition: %w", err)
	}
	var out []graph.Condition
	for operator, keys := range operators {
		for key, value := range keys {
			out = append(out, graph.Condition{
				Operator: operator,
				Key:      key,
				Values:   stringOrList(value),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Operator != out[j].Operator {
			return out[i].Operator < out[j].Operator
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func stringOrList(raw json.RawMessage) []string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if raw[0] == '[' {
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil
		}
		return values
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return []string{value}
}
