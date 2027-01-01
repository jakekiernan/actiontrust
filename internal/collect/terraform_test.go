package collect

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTerraformPlanFixtures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fixture string
		golden  string
	}{
		{
			name:    "well scoped immutable",
			fixture: "well-scoped-immutable.json",
			golden:  "well-scoped-immutable.golden.json",
		},
		{
			name:    "vulnerable legacy wildcard",
			fixture: "vulnerable-legacy-wildcard.json",
			golden:  "vulnerable-legacy-wildcard.golden.json",
		},
		{
			name:    "unknown trust policy",
			fixture: "unknown-trust-policy.json",
			golden:  "unknown-trust-policy.golden.json",
		},
		{
			name:    "child module inline policy",
			fixture: "child-module-inline.json",
			golden:  "child-module-inline.golden.json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			planPath := filepath.Join("..", "..", "testdata", "fixtures", "terraform", "plan-json", tt.fixture)
			file, err := os.Open(planPath)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()

			snap, err := ParseTerraformPlan(file)
			if err != nil {
				t.Fatalf("ParseTerraformPlan: %v", err)
			}
			got, err := json.MarshalIndent(snap, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')

			goldenPath := filepath.Join("testdata", tt.golden)
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err = os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(goldenPath, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("golden mismatch for %s\n got: %s\nwant: %s", tt.golden, got, want)
			}
		})
	}
}

func TestParseTerraformPlanErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "invalid json", input: "{", wantErr: "decode terraform plan"},
		{name: "empty object", input: "{}", wantErr: "no planned_values or resource_changes"},
		{name: "invalid trust policy", input: `{
			"planned_values": {"root_module": {"resources": [{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {"name": "payments-deploy", "assume_role_policy": "{"}
			}]}}
		}`, wantErr: "decode policy"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseTerraformPlan(strings.NewReader(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseTerraformPlanRejectsOversizedInput(t *testing.T) {
	t.Parallel()

	_, err := ParseTerraformPlan(bytes.NewReader(bytes.Repeat([]byte("a"), 33)), WithMaxPlanBytes(32))
	if err == nil || !strings.Contains(err.Error(), "exceeds 32 bytes") {
		t.Fatalf("error = %v, want size limit", err)
	}
}

func TestParseTerraformPlanUnknownAndMissingFields(t *testing.T) {
	t.Parallel()

	snap, err := ParseTerraformPlan(strings.NewReader(`{
		"planned_values": {"root_module": {"resources": [
			{
				"address": "aws_iam_role.deploy",
				"mode": "managed",
				"type": "aws_iam_role",
				"values": {"name": "payments-deploy"}
			},
			{
				"address": "aws_iam_openid_connect_provider.github",
				"mode": "managed",
				"type": "aws_iam_openid_connect_provider",
				"values": {"url": "https://token.actions.githubusercontent.com"}
			},
			{
				"address": "aws_iam_role_policy_attachment.deploy",
				"mode": "managed",
				"type": "aws_iam_role_policy_attachment",
				"values": {"role": "payments-deploy"}
			}
		]}},
		"resource_changes": [{
			"address": "aws_iam_role_policy_attachment.deploy",
			"change": {"after_unknown": {"policy_arn": true}}
		}, {
			"address": "aws_iam_openid_connect_provider.github",
			"change": {"after_unknown": {"client_id_list": true, "arn": true}}
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.AWS.Roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(snap.AWS.Roles))
	}
	role := snap.AWS.Roles[0]
	if !role.Trust.Unknown {
		t.Fatal("missing assume_role_policy should be unknown")
	}
	if len(role.Permissions.Managed) != 1 || !role.Permissions.Managed[0].ARN.Unknown {
		t.Fatalf("attachment ARN should be unknown: %+v", role.Permissions.Managed)
	}
	if len(snap.AWS.Providers) != 1 || !snap.AWS.Providers[0].ClientIDs.Unknown || !snap.AWS.Providers[0].ARN.Unknown {
		t.Fatalf("provider unknown fields: %+v", snap.AWS.Providers)
	}
}

func TestPolicyHelpers(t *testing.T) {
	t.Parallel()

	trust, err := parseTrustPolicy(json.RawMessage(`{
		"Statement": {
			"Effect": "Deny",
			"Principal": "*",
			"NotAction": "sts:AssumeRoleWithWebIdentity",
			"Condition": {
				"StringNotEquals": {
					"token.actions.githubusercontent.com:sub": ["a", "b"]
				}
			}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(trust.Statements) != 1 || !trust.Statements[0].Principals.Wildcard {
		t.Fatalf("unexpected trust: %+v", trust)
	}
	if got := trust.Statements[0].Conditions[0].Values; len(got) != 2 {
		t.Fatalf("condition values = %v", got)
	}

	if _, err := parsePermissionPolicy(json.RawMessage(`{"Version":"2012-10-17"}`)); err == nil {
		t.Fatal("expected missing Statement error")
	}
}
