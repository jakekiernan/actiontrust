package collect

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// MaxPlanBytes is the largest Terraform plan JSON the collector will read.
// The limit keeps a hostile or accidental oversized plan from exhausting memory.
const MaxPlanBytes = 8 << 20

type planFile struct {
	FormatVersion  string           `json:"format_version"`
	PlannedValues  *plannedValues   `json:"planned_values"`
	ResourceChange []resourceChange `json:"resource_changes"`
}

type plannedValues struct {
	RootModule module `json:"root_module"`
}

type module struct {
	Resources    []plannedResource `json:"resources"`
	ChildModules []module          `json:"child_modules"`
}

type plannedResource struct {
	Address string                     `json:"address"`
	Mode    string                     `json:"mode"`
	Type    string                     `json:"type"`
	Values  map[string]json.RawMessage `json:"values"`
}

type resourceChange struct {
	Address string `json:"address"`
	Change  struct {
		After        map[string]json.RawMessage `json:"after"`
		AfterUnknown json.RawMessage            `json:"after_unknown"`
	} `json:"change"`
}

type collectedResource struct {
	Address      string
	Type         string
	Values       map[string]json.RawMessage
	AfterUnknown map[string]json.RawMessage
}

// ParseTerraformPlan reads Terraform plan JSON and returns the AWS inventory.
// Computed values listed in after_unknown become unknown fields. The parser
// does not invent ARNs, policy documents, or client ID lists.
func ParseTerraformPlan(r io.Reader) (Snapshot, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPlanBytes+1))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read terraform plan: %w", err)
	}
	if len(data) > MaxPlanBytes {
		return Snapshot{}, fmt.Errorf("terraform plan exceeds %d bytes", MaxPlanBytes)
	}

	var plan planFile
	if err = json.Unmarshal(data, &plan); err != nil {
		return Snapshot{}, fmt.Errorf("decode terraform plan: %w", err)
	}
	if plan.PlannedValues == nil && len(plan.ResourceChange) == 0 {
		return Snapshot{}, fmt.Errorf("terraform plan has no planned_values or resource_changes")
	}

	resources := map[string]collectedResource{}
	if plan.PlannedValues != nil {
		walkModule(plan.PlannedValues.RootModule, resources)
	}
	for _, change := range plan.ResourceChange {
		current := resources[change.Address]
		current.Address = change.Address
		if current.Type == "" {
			current.Type = resourceType(change.Address)
		}
		if current.Values == nil {
			current.Values = change.Change.After
		}
		var unknown map[string]json.RawMessage
		unknown, err = decodeUnknownMap(change.Change.AfterUnknown)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%s: %w", change.Address, err)
		}
		current.AfterUnknown = unknown
		resources[change.Address] = current
	}

	inv, err := buildInventory(resources)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{AWS: inv}, nil
}

func walkModule(mod module, out map[string]collectedResource) {
	for _, res := range mod.Resources {
		if res.Mode != "" && res.Mode != "managed" {
			continue
		}
		out[res.Address] = collectedResource{
			Address: res.Address,
			Type:    res.Type,
			Values:  res.Values,
		}
	}
	for _, child := range mod.ChildModules {
		walkModule(child, out)
	}
}

func buildInventory(resources map[string]collectedResource) (graph.Inventory, error) {
	roles := []graph.CloudRole{}
	providers := []graph.OIDCProvider{}
	policiesByARN := map[string]collectedResource{}
	policiesByName := map[string]collectedResource{}
	var inline []collectedResource
	var attachments []collectedResource

	addresses := make([]string, 0, len(resources))
	for address := range resources {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)

	for _, address := range addresses {
		res := resources[address]
		switch res.Type {
		case "aws_iam_role":
			role, err := parseRole(res)
			if err != nil {
				return graph.Inventory{}, fmt.Errorf("%s: %w", address, err)
			}
			roles = append(roles, role)
		case "aws_iam_openid_connect_provider":
			providers = append(providers, parseProvider(res))
		case "aws_iam_policy":
			if arn := knownString(res, "arn"); arn != "" {
				policiesByARN[arn] = res
			}
			if name := knownString(res, "name"); name != "" {
				policiesByName[name] = res
			}
		case "aws_iam_role_policy":
			inline = append(inline, res)
		case "aws_iam_role_policy_attachment":
			attachments = append(attachments, res)
		}
	}

	for i := range roles {
		attachRolePolicies(&roles[i], inline, attachments, policiesByARN, policiesByName)
	}

	return graph.Inventory{Roles: roles, Providers: providers}, nil
}

func parseRole(res collectedResource) (graph.CloudRole, error) {
	role := graph.CloudRole{
		Address: res.Address,
		Name:    stringField(res, "name"),
		ARN:     stringField(res, "arn"),
		Permissions: graph.PermissionSet{
			Boundary: stringField(res, "permissions_boundary"),
		},
	}

	if unknownField(res, "assume_role_policy") {
		role.Trust = graph.TrustPolicy{Unknown: true, Reason: "assume_role_policy is computed"}
	} else if raw, ok := res.Values["assume_role_policy"]; ok {
		trust, err := parseTrustPolicy(raw)
		if err != nil {
			return graph.CloudRole{}, err
		}
		role.Trust = trust
	} else {
		role.Trust = graph.TrustPolicy{Unknown: true, Reason: "assume_role_policy is missing"}
	}

	if unknownField(res, "managed_policy_arns") {
		role.Permissions.Unknown = true
		role.Permissions.Reason = "managed_policy_arns is computed"
	} else if raw, ok := res.Values["managed_policy_arns"]; ok {
		for _, arn := range stringOrList(raw) {
			role.Permissions.Managed = append(role.Permissions.Managed, graph.ManagedPolicy{
				ARN:    graph.StringField{Value: arn},
				Source: "aws_iam_role.managed_policy_arns",
				Document: graph.PolicyDocument{
					Unknown: true,
					Reason:  "managed policy document was not present in the plan",
				},
			})
		}
	}

	if unknownField(res, "inline_policy") {
		role.Permissions.Unknown = true
		role.Permissions.Reason = joinReason(role.Permissions.Reason, "inline_policy is computed")
	} else if raw, ok := res.Values["inline_policy"]; ok {
		inlines, err := parseInlineBlocks(raw)
		if err != nil {
			return graph.CloudRole{}, err
		}
		role.Permissions.Inline = append(role.Permissions.Inline, inlines...)
	}

	if unknownField(res, "permissions_boundary") {
		role.Permissions.Boundary = graph.StringField{Unknown: true, Reason: "permissions_boundary is computed"}
	}

	return role, nil
}

func parseInlineBlocks(raw json.RawMessage) ([]graph.InlinePolicy, error) {
	var blocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return nil, fmt.Errorf("decode inline_policy: %w", err)
	}
	var out []graph.InlinePolicy
	for _, block := range blocks {
		item := graph.InlinePolicy{Source: "aws_iam_role.inline_policy"}
		if name, ok := block["name"]; ok {
			var value string
			if err := json.Unmarshal(name, &value); err == nil {
				item.Name = graph.StringField{Value: value}
			}
		}
		if policy, ok := block["policy"]; ok {
			doc, err := parsePermissionPolicy(policy)
			if err != nil {
				return nil, err
			}
			item.Document = doc
		} else {
			item.Document = graph.PolicyDocument{Unknown: true, Reason: "inline policy document is missing"}
		}
		out = append(out, item)
	}
	return out, nil
}

func parseProvider(res collectedResource) graph.OIDCProvider {
	return graph.OIDCProvider{
		Address:   res.Address,
		ARN:       stringField(res, "arn"),
		URL:       stringField(res, "url"),
		ClientIDs: stringListField(res, "client_id_list"),
	}
}

func attachRolePolicies(
	role *graph.CloudRole,
	inline []collectedResource,
	attachments []collectedResource,
	policiesByARN map[string]collectedResource,
	policiesByName map[string]collectedResource,
) {
	roleName := role.Name.Value
	for _, res := range inline {
		if !roleRefMatches(res, roleName) {
			continue
		}
		item := graph.InlinePolicy{
			Name:   stringField(res, "name"),
			Source: res.Address,
		}
		if unknownField(res, "policy") {
			item.Document = graph.PolicyDocument{Unknown: true, Reason: "policy is computed"}
		} else if raw, ok := res.Values["policy"]; ok {
			doc, err := parsePermissionPolicy(raw)
			if err != nil {
				item.Document = graph.PolicyDocument{Unknown: true, Reason: err.Error()}
			} else {
				item.Document = doc
			}
		} else {
			item.Document = graph.PolicyDocument{Unknown: true, Reason: "policy is missing"}
		}
		role.Permissions.Inline = append(role.Permissions.Inline, item)
	}

	for _, res := range attachments {
		if !roleRefMatches(res, roleName) {
			continue
		}
		managed := graph.ManagedPolicy{
			ARN:    stringField(res, "policy_arn"),
			Source: res.Address,
		}
		if managed.ARN.Unknown {
			managed.Document = graph.PolicyDocument{Unknown: true, Reason: "policy_arn is computed"}
			role.Permissions.Managed = append(role.Permissions.Managed, managed)
			continue
		}
		if policy, ok := policiesByARN[managed.ARN.Value]; ok {
			managed.Name = stringField(policy, "name")
			managed.Document = policyDocumentFromResource(policy)
		} else {
			managed.Document = graph.PolicyDocument{
				Unknown: true,
				Reason:  "managed policy document was not present in the plan",
			}
		}
		role.Permissions.Managed = append(role.Permissions.Managed, managed)
	}

	for i := range role.Permissions.Managed {
		managed := &role.Permissions.Managed[i]
		if managed.ARN.Unknown || !managed.Document.Unknown {
			continue
		}
		if policy, ok := policiesByARN[managed.ARN.Value]; ok {
			managed.Name = stringField(policy, "name")
			managed.Document = policyDocumentFromResource(policy)
			continue
		}
		if name := policyNameFromARN(managed.ARN.Value); name != "" {
			if policy, ok := policiesByName[name]; ok {
				managed.Name = stringField(policy, "name")
				managed.Document = policyDocumentFromResource(policy)
			}
		}
	}
}

func policyDocumentFromResource(res collectedResource) graph.PolicyDocument {
	if unknownField(res, "policy") {
		return graph.PolicyDocument{Unknown: true, Reason: "policy is computed"}
	}
	raw, ok := res.Values["policy"]
	if !ok {
		return graph.PolicyDocument{Unknown: true, Reason: "policy is missing"}
	}
	doc, err := parsePermissionPolicy(raw)
	if err != nil {
		return graph.PolicyDocument{Unknown: true, Reason: err.Error()}
	}
	return doc
}

func roleRefMatches(res collectedResource, roleName string) bool {
	if roleName == "" || unknownField(res, "role") {
		return false
	}
	return knownString(res, "role") == roleName
}

func stringField(res collectedResource, key string) graph.StringField {
	if unknownField(res, key) {
		return graph.StringField{Unknown: true, Reason: key + " is computed"}
	}
	raw, ok := res.Values[key]
	if !ok || string(raw) == "null" {
		return graph.StringField{}
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return graph.StringField{Unknown: true, Reason: key + " is not a string"}
	}
	return graph.StringField{Value: value}
}

func stringListField(res collectedResource, key string) graph.StringListField {
	if unknownField(res, key) {
		return graph.StringListField{Unknown: true, Reason: key + " is computed"}
	}
	raw, ok := res.Values[key]
	if !ok || string(raw) == "null" {
		return graph.StringListField{}
	}
	return graph.StringListField{Values: stringOrList(raw)}
}

func knownString(res collectedResource, key string) string {
	field := stringField(res, key)
	if field.Unknown {
		return ""
	}
	return field.Value
}

func unknownField(res collectedResource, key string) bool {
	if unknownValue(res.AfterUnknown["*"]) {
		return true
	}
	raw, ok := res.AfterUnknown[key]
	if !ok {
		return false
	}
	return unknownValue(raw)
}

func unknownValue(raw json.RawMessage) bool {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "false" {
		return false
	}
	if string(raw) == "true" {
		return true
	}
	var nested any
	if err := json.Unmarshal(raw, &nested); err != nil {
		return true
	}
	return containsUnknown(nested)
}

func containsUnknown(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case []any:
		for _, item := range typed {
			if containsUnknown(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range typed {
			if containsUnknown(item) {
				return true
			}
		}
	}
	return false
}

func decodeUnknownMap(raw json.RawMessage) (map[string]json.RawMessage, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "false" {
		return nil, nil
	}
	if string(raw) == "true" {
		return map[string]json.RawMessage{"*": json.RawMessage("true")}, nil
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode after_unknown: %w", err)
	}
	return out, nil
}

func resourceType(address string) string {
	address = strings.TrimPrefix(address, "module.")
	parts := strings.Split(address, ".")
	for i := 0; i < len(parts)-1; i++ {
		if strings.HasPrefix(parts[i], "aws_") {
			return parts[i]
		}
	}
	return ""
}

func policyNameFromARN(arn string) string {
	const marker = ":policy/"
	i := strings.LastIndex(arn, marker)
	if i < 0 {
		return ""
	}
	return arn[i+len(marker):]
}

func joinReason(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}
