package collect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseTerraformPlanResourceChangesOnly(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"resource_changes": [{
			"address": "module.payments.aws_iam_role.deploy",
			"change": {
				"after": {
					"name": "payments-deploy",
					"arn": 12,
					"assume_role_policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com\"},\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}"
				},
				"after_unknown": false
			}
		}, {
			"address": "aws_s3_bucket.logs",
			"change": {"after": {"bucket": "example-logs"}, "after_unknown": {}}
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(snap.AWS.Roles))
	}
	if !snap.AWS.Roles[0].ARN.Unknown {
		t.Fatal("non-string arn should be unknown")
	}
}

func TestParseTerraformPlanComputedPermissionFields(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "data.aws_iam_role.ignored",
				"mode": "data",
				"type": "aws_iam_role",
				"values": {"name": "ignored"}
			},
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {"name": "payments-deploy", "assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}"}
			},
			{
				"address": "aws_iam_policy.deploy",
				"mode": "managed",
				"type": "aws_iam_policy",
				"values": {"name": "payments-deploy", "policy": "{"}
			},
			{
				"address": "aws_iam_role_policy.inline",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"values": {"name": "inline", "role": "payments-deploy"}
			},
			{
				"address": "aws_iam_role_policy.other",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"values": {"name": "other", "role": "other-role", "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"}
			},
			{
				"address": "aws_iam_role_policy_attachment.named",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {"role": "payments-deploy", "policy_arn": "arn:aws:iam::123456789012:policy/payments-deploy"}
			}
		]}},
		"resource_changes": [{
			"address": "aws_iam_role.deploy",
			"change": {"after_unknown": {
				"managed_policy_arns": true,
				"inline_policy": [true],
				"permissions_boundary": true
			}}
		}, {
			"address": "aws_iam_role_policy.inline",
			"change": {"after_unknown": {"policy": true}}
		}, {
			"address": "aws_iam_policy.deploy",
			"change": {"after_unknown": true}
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(snap.AWS.Roles))
	}
	role := snap.AWS.Roles[0]
	if !role.Permissions.Unknown {
		t.Fatal("computed managed_policy_arns and inline_policy should mark permissions unknown")
	}
	if !role.Permissions.Boundary.Unknown {
		t.Fatal("computed permissions_boundary should be unknown")
	}
	if len(role.Permissions.Inline) != 1 || !role.Permissions.Inline[0].Document.Unknown {
		t.Fatalf("inline policy = %+v", role.Permissions.Inline)
	}
	if len(role.Permissions.Managed) != 1 || !role.Permissions.Managed[0].Document.Unknown {
		t.Fatalf("managed policy = %+v", role.Permissions.Managed)
	}
}

func TestParseTerraformPlanRejectsBadUnknownMap(t *testing.T) {
	t.Parallel()

	_, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": []}},
		"resource_changes": [{
			"address": "aws_iam_role.deploy",
			"change": {"after_unknown": "sometimes"}
		}]
	}`))
	if err == nil || !strings.Contains(err.Error(), "after_unknown") {
		t.Fatalf("error = %v, want after_unknown", err)
	}
}

func TestParseHelpers(t *testing.T) {
	t.Parallel()

	if got := resourceType("module.payments.aws_iam_role.deploy"); got != "aws_iam_role" {
		t.Fatalf("resourceType = %q", got)
	}
	if got := policyNameFromARN("arn:aws:iam::123456789012:policy/payments-deploy"); got != "payments-deploy" {
		t.Fatalf("policyNameFromARN = %q", got)
	}
	if got := policyNameFromARN("not-an-arn"); got != "" {
		t.Fatalf("policyNameFromARN = %q", got)
	}
	if got := roleNameFromRef("arn:aws:iam::123456789012:role/service/payments-deploy"); got != "payments-deploy" {
		t.Fatalf("roleNameFromRef = %q", got)
	}
	if got := joinReason("a", "b"); got != "a; b" {
		t.Fatalf("joinReason = %q", got)
	}
	if !containsUnknown([]any{false, map[string]any{"policy": true}}) {
		t.Fatal("expected nested unknown")
	}
	if containsUnknown("nope") {
		t.Fatal("string is not unknown")
	}
	if _, err := decodeUnknownMap(json.RawMessage(`"sometimes"`)); err == nil {
		t.Fatal("expected decode error")
	}
	if _, err := parseInlineBlocks(json.RawMessage(`{}`)); err == nil {
		t.Fatal("expected inline_policy decode error")
	}
	blocks, err := parseInlineBlocks(json.RawMessage(`[{"name":"read"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || !blocks[0].Document.Unknown {
		t.Fatalf("missing inline document: %+v", blocks)
	}
	if _, err := decodePolicyDocument(json.RawMessage(`"\"\""`)); err == nil {
		t.Fatal("expected empty encoded policy error")
	}
	if _, err := parseConditions(json.RawMessage(`[]`)); err == nil {
		t.Fatal("expected condition decode error")
	}
	if got := stringOrList(json.RawMessage(`{}`)); got != nil {
		t.Fatalf("stringOrList = %v", got)
	}
	if got := parsePrincipal(json.RawMessage(`"arn:aws:iam::123456789012:root"`)); got.Wildcard {
		t.Fatal("non-wildcard principal string should not be wildcard")
	}
}
