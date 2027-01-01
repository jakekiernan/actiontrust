package collect

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

func TestParseTerraformPlanWellKnownManagedPolicies(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {
					"name": "payments-deploy",
					"arn": "arn:aws:iam::123456789012:role/payments-deploy",
					"assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}",
					"managed_policy_arns": [
						"arn:aws:iam::aws:policy/AdministratorAccess",
						"arn:aws:iam::aws:policy/ReadOnlyAccess"
					]
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.power",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "payments-deploy",
					"policy_arn": "arn:aws:iam::aws:policy/PowerUserAccess"
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.iam",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "payments-deploy",
					"policy_arn": "arn:aws-us-gov:iam::aws:policy/IAMFullAccess"
				}
			}
		]}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(snap.AWS.Roles))
	}

	want := map[string]graph.PrivilegeClass{
		"arn:aws:iam::aws:policy/AdministratorAccess":  graph.PrivilegeAdmin,
		"arn:aws:iam::aws:policy/ReadOnlyAccess":       graph.PrivilegeRead,
		"arn:aws:iam::aws:policy/PowerUserAccess":      graph.PrivilegeWrite,
		"arn:aws-us-gov:iam::aws:policy/IAMFullAccess": graph.PrivilegeAdmin,
	}
	got := map[string]graph.ManagedPolicy{}
	for _, managed := range snap.AWS.Roles[0].Permissions.Managed {
		got[managed.ARN.Value] = managed
	}
	if len(got) != len(want) {
		t.Fatalf("managed policies = %+v", snap.AWS.Roles[0].Permissions.Managed)
	}
	for arn, class := range want {
		managed, ok := got[arn]
		if !ok {
			t.Fatalf("missing managed policy %s", arn)
		}
		if managed.Document.PrivilegeClass != class {
			t.Fatalf("%s class = %q, want %q", arn, managed.Document.PrivilegeClass, class)
		}
		if !managed.Document.Unknown {
			t.Fatalf("%s should keep the full document unknown", arn)
		}
		if !strings.Contains(managed.Document.Reason, "privilege class "+string(class)) {
			t.Fatalf("%s reason = %q", arn, managed.Document.Reason)
		}
		if !strings.Contains(managed.Document.Reason, "live AWS collection") {
			t.Fatalf("%s reason should mention live AWS collection: %q", arn, managed.Document.Reason)
		}
		if managed.Name.Value == "" {
			t.Fatalf("%s missing well-known name", arn)
		}
	}
}

func TestParseTerraformPlanUnresolvedManagedPolicyProvenance(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {
					"name": "payments-deploy",
					"assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}",
					"managed_policy_arns": ["arn:aws:iam::123456789012:policy/payments-deploy"]
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.custom",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "payments-deploy",
					"policy_arn": "arn:aws:iam::123456789012:policy/custom-admin"
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.lookalike",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "payments-deploy",
					"policy_arn": "arn:aws:iam::123456789012:policy/AdministratorAccess"
				}
			},
			{
				"address": "aws_iam_policy.lookalike",
				"mode": "managed",
				"type": "aws_iam_policy",
				"values": {
					"name": "AdministratorAccess",
					"arn": "arn:aws:iam::123456789012:policy/AdministratorAccess",
					"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"
				}
			}
		]}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(snap.AWS.Roles))
	}
	managed := snap.AWS.Roles[0].Permissions.Managed
	if len(managed) != 3 {
		t.Fatalf("managed policies = %+v", managed)
	}
	for _, policy := range managed {
		if policy.ARN.Value == "arn:aws:iam::123456789012:policy/AdministratorAccess" {
			if policy.Document.Unknown || policy.Document.PrivilegeClass != "" {
				t.Fatalf("customer lookalike should use the plan document: %+v", policy)
			}
			continue
		}
		if !policy.Document.Unknown {
			t.Fatalf("unresolved policy should stay unknown: %+v", policy)
		}
		if policy.Document.PrivilegeClass != "" {
			t.Fatalf("customer policy should not get a well-known class: %+v", policy)
		}
		if policy.Document.Reason != "managed policy document was not present in the plan; can be resolved by live AWS collection" {
			t.Fatalf("reason = %q", policy.Document.Reason)
		}
	}
}

func TestParseTerraformPlanLinksRoleARNs(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {
					"name": "payments-deploy",
					"arn": "arn:aws:iam::123456789012:role/service/payments-deploy",
					"assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}"
				}
			},
			{
				"address": "aws_iam_role.other",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {
					"name": "other-role",
					"arn": "arn:aws:iam::123456789012:role/other-role",
					"assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}"
				}
			},
			{
				"address": "aws_iam_role_policy.inline",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"values": {
					"name": "inline",
					"role": "arn:aws:iam::123456789012:role/service/payments-deploy",
					"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.deploy",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "arn:aws:iam::123456789012:role/service/payments-deploy",
					"policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"
				}
			},
			{
				"address": "aws_iam_role_policy.other",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"values": {
					"name": "other",
					"role": "arn:aws:iam::123456789012:role/other-role",
					"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:PutObject\",\"Resource\":\"*\"}]}"
				}
			},
			{
				"address": "aws_iam_role_policy.policy-arn",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"values": {
					"name": "not-a-role",
					"role": "arn:aws:iam::123456789012:policy/payments-deploy",
					"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
				}
			}
		]}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 2 {
		t.Fatalf("roles = %d, want 2", len(snap.AWS.Roles))
	}

	var deploy, other graph.CloudRole
	for _, role := range snap.AWS.Roles {
		switch role.Name.Value {
		case "payments-deploy":
			deploy = role
		case "other-role":
			other = role
		}
	}
	if len(deploy.Permissions.Inline) != 1 || deploy.Permissions.Inline[0].Name.Value != "inline" {
		t.Fatalf("deploy inline = %+v", deploy.Permissions.Inline)
	}
	if len(deploy.Permissions.Managed) != 1 || deploy.Permissions.Managed[0].Document.PrivilegeClass != graph.PrivilegeRead {
		t.Fatalf("deploy managed = %+v", deploy.Permissions.Managed)
	}
	if len(other.Permissions.Inline) != 1 || other.Permissions.Inline[0].Name.Value != "other" {
		t.Fatalf("other inline = %+v", other.Permissions.Inline)
	}
	if len(other.Permissions.Managed) != 0 {
		t.Fatalf("other managed = %+v", other.Permissions.Managed)
	}
}

func TestParseTerraformPlanMaxBytesOption(t *testing.T) {
	t.Parallel()

	if DefaultMaxPlanBytes != 64<<20 {
		t.Fatalf("DefaultMaxPlanBytes = %d, want 64 MiB", DefaultMaxPlanBytes)
	}
	if MaxPlanBytes != DefaultMaxPlanBytes {
		t.Fatalf("MaxPlanBytes = %d, want default", MaxPlanBytes)
	}

	plan := `{"planned_values":{"root_module":{"resources":[]}}}`
	if _, err := ParseTerraformPlan(strings.NewReader(plan), WithMaxPlanBytes(int64(len(plan)))); err != nil {
		t.Fatalf("plan at the configured cap should parse: %v", err)
	}
	if _, err := ParseTerraformPlan(strings.NewReader(plan), WithMaxPlanBytes(int64(len(plan)-1))); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v, want configured cap", err)
	}
	if _, err := ParseTerraformPlan(strings.NewReader(plan), WithMaxPlanBytes(0)); err == nil || !strings.Contains(err.Error(), "positive") {
		t.Fatalf("error = %v, want positive cap", err)
	}

	// A plan larger than the previous 8 MiB default must succeed under the
	// new 64 MiB default.
	var buf bytes.Buffer
	buf.WriteString(`{"planned_values":{"root_module":{"resources":[]}},"padding":"`)
	buf.Write(bytes.Repeat([]byte("a"), 8<<20))
	buf.WriteString(`"}`)
	snap, err := ParseTerraformPlan(&buf)
	if err != nil {
		t.Fatalf("plan larger than 8 MiB should parse under the 64 MiB default: %v", err)
	}
	if len(snap.AWS.Roles) != 0 {
		t.Fatalf("roles = %d, want 0", len(snap.AWS.Roles))
	}
}

func TestRoleNameFromRef(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{in: "payments-deploy", want: "payments-deploy"},
		{in: "arn:aws:iam::123456789012:role/payments-deploy", want: "payments-deploy"},
		{in: "arn:aws:iam::123456789012:role/service/payments-deploy", want: "payments-deploy"},
		{in: "arn:aws:iam::123456789012:role/engineering/team/payments-deploy", want: "payments-deploy"},
		{in: "arn:aws-us-gov:iam::123456789012:role/payments-deploy", want: "payments-deploy"},
		{in: "arn:aws:iam::123456789012:policy/payments-deploy", want: ""},
		{in: "arn:aws:iam::123456789012:role/", want: ""},
		{in: "arn:aws:s3:::example-bucket", want: ""},
		{in: "arn:aws:iam:123456789012:role/payments-deploy", want: ""},
		{in: "", want: ""},
	}
	for _, tt := range tests {
		if got := roleNameFromRef(tt.in); got != tt.want {
			t.Fatalf("roleNameFromRef(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLookupWellKnownManagedPolicy(t *testing.T) {
	t.Parallel()

	known, ok := lookupWellKnownManagedPolicy("arn:aws:iam::aws:policy/AdministratorAccess")
	if !ok || known.Class != graph.PrivilegeAdmin {
		t.Fatalf("AdministratorAccess = %+v, %v", known, ok)
	}
	if _, ok := lookupWellKnownManagedPolicy("arn:aws:iam::123456789012:policy/AdministratorAccess"); ok {
		t.Fatal("customer-managed AdministratorAccess must not match the well-known table")
	}
	if _, ok := lookupWellKnownManagedPolicy("arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"); ok {
		t.Fatal("unlisted AWS managed policy must stay unknown")
	}

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {
					"name": "payments-deploy",
					"assume_role_policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}"
				}
			},
			{
				"address": "aws_iam_policy.lookalike",
				"mode": "managed",
				"type": "aws_iam_policy",
				"values": {
					"name": "AdministratorAccess",
					"arn": "arn:aws:iam::123456789012:policy/AdministratorAccess",
					"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"
				}
			},
			{
				"address": "aws_iam_role_policy_attachment.admin",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {
					"role": "payments-deploy",
					"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"
				}
			}
		]}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 || len(snap.AWS.Roles[0].Permissions.Managed) != 1 {
		t.Fatalf("roles = %+v", snap.AWS.Roles)
	}
	managed := snap.AWS.Roles[0].Permissions.Managed[0]
	if managed.Document.PrivilegeClass != graph.PrivilegeAdmin {
		t.Fatalf("AWS managed AdministratorAccess should keep the well-known class: %+v", managed)
	}

	if _, ok := lookupWellKnownManagedPolicy("not-an-arn"); ok {
		t.Fatal("non-ARN must not match the well-known table")
	}
	if _, ok := lookupWellKnownManagedPolicy("arn:aws:iam::aws:policy/"); ok {
		t.Fatal("empty AWS managed policy path must not match")
	}
	if _, ok := lookupWellKnownManagedPolicy("arn:aws:iam::aws:role/AdministratorAccess"); ok {
		t.Fatal("AWS role ARN must not match the well-known policy table")
	}
}

func TestRoleRefMatchesUnknownAndARN(t *testing.T) {
	t.Parallel()

	role := graph.CloudRole{
		Name: graph.StringField{Unknown: true, Reason: "name is computed"},
		ARN:  graph.StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
	}
	res := collectedResource{Values: map[string]json.RawMessage{
		"role": json.RawMessage(`"arn:aws:iam::123456789012:role/payments-deploy"`),
	}}
	if !roleRefMatches(res, role) {
		t.Fatal("attachment role ARN should match the collected role ARN")
	}

	unknownRole := collectedResource{
		Values:       map[string]json.RawMessage{"role": json.RawMessage(`"payments-deploy"`)},
		AfterUnknown: map[string]json.RawMessage{"role": json.RawMessage("true")},
	}
	if roleRefMatches(unknownRole, graph.CloudRole{Name: graph.StringField{Value: "payments-deploy"}}) {
		t.Fatal("computed role reference must not match")
	}

	emptyRole := collectedResource{Values: map[string]json.RawMessage{"role": json.RawMessage(`""`)}}
	if roleRefMatches(emptyRole, graph.CloudRole{Name: graph.StringField{Value: "payments-deploy"}}) {
		t.Fatal("empty role reference must not match")
	}
}
