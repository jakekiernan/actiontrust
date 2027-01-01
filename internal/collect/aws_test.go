package collect

import (
	"context"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

type fakeIAM struct{}

func (fakeIAM) ListRoles(context.Context, *iam.ListRolesInput, ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	return &iam.ListRolesOutput{Roles: []types.Role{{
		RoleName: aws.String("payments-deploy"),
		Arn:      aws.String("arn:aws:iam::123456789012:role/payments-deploy"),
	}}}, nil
}

func (fakeIAM) GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	doc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/payments-api:environment:prod"}}}]}`)
	return &iam.GetRoleOutput{Role: &types.Role{
		RoleName:                 aws.String("payments-deploy"),
		Arn:                      aws.String("arn:aws:iam::123456789012:role/payments-deploy"),
		AssumeRolePolicyDocument: aws.String(doc),
	}}, nil
}

func (fakeIAM) ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: []types.AttachedPolicy{{
		PolicyArn:  aws.String("arn:aws:iam::aws:policy/ReadOnlyAccess"),
		PolicyName: aws.String("ReadOnlyAccess"),
	}}}, nil
}

func (fakeIAM) GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	return &iam.GetPolicyOutput{Policy: &types.Policy{DefaultVersionId: aws.String("v1")}}, nil
}

func (fakeIAM) GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	doc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)
	return &iam.GetPolicyVersionOutput{PolicyVersion: &types.PolicyVersion{Document: aws.String(doc)}}, nil
}

func (fakeIAM) ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	return &iam.ListRolePoliciesOutput{PolicyNames: []string{"inline"}}, nil
}

func (fakeIAM) GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	doc := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}]}`)
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(doc), PolicyName: aws.String("inline")}, nil
}

func (fakeIAM) ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error) {
	return &iam.ListOpenIDConnectProvidersOutput{OpenIDConnectProviderList: []types.OpenIDConnectProviderListEntry{{
		Arn: aws.String("arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"),
	}}}, nil
}

func (fakeIAM) GetOpenIDConnectProvider(context.Context, *iam.GetOpenIDConnectProviderInput, ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error) {
	return &iam.GetOpenIDConnectProviderOutput{
		Url:          aws.String("token.actions.githubusercontent.com"),
		ClientIDList: []string{"sts.amazonaws.com"},
	}, nil
}

func TestReadAWSIAM(t *testing.T) {
	t.Parallel()

	inv, err := ReadAWSIAM(context.Background(), fakeIAM{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Roles) != 1 || inv.Roles[0].Name.Value != "payments-deploy" {
		t.Fatalf("roles = %+v", inv.Roles)
	}
	if inv.Roles[0].Trust.Unknown || len(inv.Roles[0].Permissions.Managed) != 1 || len(inv.Roles[0].Permissions.Inline) != 1 {
		t.Fatalf("role = %+v", inv.Roles[0])
	}
	if len(inv.Providers) != 1 || len(inv.Providers[0].ClientIDs.Values) != 1 {
		t.Fatalf("providers = %+v", inv.Providers)
	}
}

func TestReadAWSIAMRequiresClient(t *testing.T) {
	t.Parallel()

	if _, err := ReadAWSIAM(context.Background(), nil); err == nil {
		t.Fatal("expected error")
	}
}
