package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// IAMClient is the read-only IAM surface the live collector uses.
type IAMClient interface {
	ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
	GetRole(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListAttachedRolePolicies(ctx context.Context, params *iam.ListAttachedRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
	GetPolicy(ctx context.Context, params *iam.GetPolicyInput, optFns ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(ctx context.Context, params *iam.GetPolicyVersionInput, optFns ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	ListRolePolicies(ctx context.Context, params *iam.ListRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	GetRolePolicy(ctx context.Context, params *iam.GetRolePolicyInput, optFns ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	ListOpenIDConnectProviders(ctx context.Context, params *iam.ListOpenIDConnectProvidersInput, optFns ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error)
	GetOpenIDConnectProvider(ctx context.Context, params *iam.GetOpenIDConnectProviderInput, optFns ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error)
}

// ReadAWSIAM lists GitHub OIDC roles and providers with read-only IAM calls.
func ReadAWSIAM(ctx context.Context, client IAMClient) (graph.Inventory, error) {
	if client == nil {
		return graph.Inventory{}, fmt.Errorf("iam client is required")
	}
	providers, err := listProviders(ctx, client)
	if err != nil {
		return graph.Inventory{}, err
	}
	roles, err := listGitHubRoles(ctx, client)
	if err != nil {
		return graph.Inventory{}, err
	}
	return graph.Inventory{Roles: roles, Providers: providers}, nil
}

// NewIAMClient loads default AWS config. It does not assume scanned roles.
func NewIAMClient(ctx context.Context) (IAMClient, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	return iam.NewFromConfig(cfg), nil
}

func listProviders(ctx context.Context, client IAMClient) ([]graph.OIDCProvider, error) {
	out, err := client.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
	if err != nil {
		return nil, fmt.Errorf("list oidc providers: %w", err)
	}
	var providers []graph.OIDCProvider
	for _, item := range out.OpenIDConnectProviderList {
		arn := aws.ToString(item.Arn)
		got, err := client.GetOpenIDConnectProvider(ctx, &iam.GetOpenIDConnectProviderInput{
			OpenIDConnectProviderArn: item.Arn,
		})
		if err != nil {
			return nil, fmt.Errorf("get oidc provider %s: %w", arn, err)
		}
		providers = append(providers, graph.OIDCProvider{
			ARN:       graph.StringField{Value: arn},
			URL:       graph.StringField{Value: "https://" + aws.ToString(got.Url)},
			ClientIDs: graph.StringListField{Values: got.ClientIDList},
		})
	}
	return providers, nil
}

func listGitHubRoles(ctx context.Context, client IAMClient) ([]graph.CloudRole, error) {
	var roles []graph.CloudRole
	var marker *string
	for {
		page, err := client.ListRoles(ctx, &iam.ListRolesInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("list roles: %w", err)
		}
		for _, listed := range page.Roles {
			role, err := readRole(ctx, client, listed)
			if err != nil {
				return nil, err
			}
			if roleTrustsGitHub(role) {
				roles = append(roles, role)
			}
		}
		if !page.IsTruncated {
			break
		}
		marker = page.Marker
	}
	return roles, nil
}

func readRole(ctx context.Context, client IAMClient, listed types.Role) (graph.CloudRole, error) {
	name := aws.ToString(listed.RoleName)
	got, err := client.GetRole(ctx, &iam.GetRoleInput{RoleName: listed.RoleName})
	if err != nil {
		return graph.CloudRole{}, fmt.Errorf("get role %s: %w", name, err)
	}
	role := graph.CloudRole{
		Name: graph.StringField{Value: name},
		ARN:  graph.StringField{Value: aws.ToString(got.Role.Arn)},
	}
	trustRaw, err := decodeIAMDocument(aws.ToString(got.Role.AssumeRolePolicyDocument))
	if err != nil {
		role.Trust = graph.TrustPolicy{Unknown: true, Reason: err.Error()}
	} else {
		trust, err := parseTrustPolicy(trustRaw)
		if err != nil {
			role.Trust = graph.TrustPolicy{Unknown: true, Reason: err.Error()}
		} else {
			role.Trust = trust
		}
	}
	if got.Role.PermissionsBoundary != nil {
		role.Permissions.Boundary = graph.StringField{Value: aws.ToString(got.Role.PermissionsBoundary.PermissionsBoundaryArn)}
	}
	if err := attachLivePolicies(ctx, client, &role); err != nil {
		return graph.CloudRole{}, err
	}
	return role, nil
}

func attachLivePolicies(ctx context.Context, client IAMClient, role *graph.CloudRole) error {
	attached, err := client.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(role.Name.Value)})
	if err != nil {
		return fmt.Errorf("list attached policies %s: %w", role.Name.Value, err)
	}
	for _, policy := range attached.AttachedPolicies {
		managed := graph.ManagedPolicy{
			ARN:    graph.StringField{Value: aws.ToString(policy.PolicyArn)},
			Name:   graph.StringField{Value: aws.ToString(policy.PolicyName)},
			Source: "iam:ListAttachedRolePolicies",
		}
		doc, readErr := readManagedPolicy(ctx, client, aws.ToString(policy.PolicyArn))
		if readErr != nil {
			managed.Document = graph.PolicyDocument{Unknown: true, Reason: readErr.Error()}
		} else {
			managed.Document = doc
		}
		if known, ok := lookupWellKnownManagedPolicy(managed.ARN.Value); ok && managed.Document.PrivilegeClass == "" {
			managed.Document.PrivilegeClass = known.Class
		}
		role.Permissions.Managed = append(role.Permissions.Managed, managed)
	}

	inline, err := client.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role.Name.Value)})
	if err != nil {
		return fmt.Errorf("list role policies %s: %w", role.Name.Value, err)
	}
	for _, name := range inline.PolicyNames {
		got, err := client.GetRolePolicy(ctx, &iam.GetRolePolicyInput{
			RoleName:   aws.String(role.Name.Value),
			PolicyName: aws.String(name),
		})
		item := graph.InlinePolicy{
			Name:   graph.StringField{Value: name},
			Source: "iam:GetRolePolicy",
		}
		if err != nil {
			item.Document = graph.PolicyDocument{Unknown: true, Reason: err.Error()}
		} else {
			raw, err := decodeIAMDocument(aws.ToString(got.PolicyDocument))
			if err != nil {
				item.Document = graph.PolicyDocument{Unknown: true, Reason: err.Error()}
			} else {
				doc, err := parsePermissionPolicy(raw)
				if err != nil {
					item.Document = graph.PolicyDocument{Unknown: true, Reason: err.Error()}
				} else {
					item.Document = doc
				}
			}
		}
		role.Permissions.Inline = append(role.Permissions.Inline, item)
	}
	return nil
}

func readManagedPolicy(ctx context.Context, client IAMClient, arn string) (graph.PolicyDocument, error) {
	meta, err := client.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil {
		return graph.PolicyDocument{}, err
	}
	version := aws.ToString(meta.Policy.DefaultVersionId)
	got, err := client.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
		PolicyArn: aws.String(arn),
		VersionId: aws.String(version),
	})
	if err != nil {
		return graph.PolicyDocument{}, err
	}
	raw, err := decodeIAMDocument(aws.ToString(got.PolicyVersion.Document))
	if err != nil {
		return graph.PolicyDocument{}, err
	}
	return parsePermissionPolicy(raw)
}

func decodeIAMDocument(value string) (json.RawMessage, error) {
	if value == "" {
		return nil, fmt.Errorf("empty policy document")
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		decoded = value
	}
	return json.RawMessage(decoded), nil
}

func roleTrustsGitHub(role graph.CloudRole) bool {
	for _, stmt := range role.Trust.Statements {
		for _, fed := range stmt.Principals.Federated {
			if len(fed) > 0 && (containsGitHub(fed) || fed == "*") {
				return true
			}
		}
		if stmt.Principals.Wildcard {
			return true
		}
	}
	return role.Trust.Unknown
}

func containsGitHub(value string) bool {
	return strings.Contains(value, "token.actions.githubusercontent.com")
}
