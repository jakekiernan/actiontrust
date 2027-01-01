package graph

import "testing"

func TestEvalConditionOperators(t *testing.T) {
	t.Parallel()

	claim := ClaimSet{Sub: "repo:example-org/payments-api:environment:prod", Aud: "sts.amazonaws.com"}
	tests := []struct {
		name string
		cond Condition
		want MatchResult
	}{
		{name: "equals hit", cond: Condition{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{claim.Sub}}, want: MatchAllow},
		{name: "equals miss", cond: Condition{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"other"}}, want: MatchDeny},
		{name: "equals missing key", cond: Condition{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:environment", Values: []string{"prod"}}, want: MatchDeny},
		{name: "not equals missing key", cond: Condition{Operator: "StringNotEquals", Key: "token.actions.githubusercontent.com:environment", Values: []string{"prod"}}, want: MatchAllow},
		{name: "not equals nor miss", cond: Condition{Operator: "StringNotEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"a", "b"}}, want: MatchAllow},
		{name: "not equals nor hit", cond: Condition{Operator: "StringNotEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{claim.Sub, "b"}}, want: MatchDeny},
		{name: "like wildcard", cond: Condition{Operator: "StringLike", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org/payments-api:*"}}, want: MatchAllow},
		{name: "not like", cond: Condition{Operator: "StringNotLike", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:other/*"}}, want: MatchAllow},
		{name: "if exists missing", cond: Condition{Operator: "StringEqualsIfExists", Key: "token.actions.githubusercontent.com:environment", Values: []string{"prod"}}, want: MatchAllow},
		{name: "null absent", cond: Condition{Operator: "Null", Key: "token.actions.githubusercontent.com:environment", Values: []string{"true"}}, want: MatchAllow},
		{name: "unsupported", cond: Condition{Operator: "ArnLike", Key: "token.actions.githubusercontent.com:sub", Values: []string{claim.Sub}}, want: MatchUnknown},
		{name: "missing repository id", cond: Condition{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:repository_id", Values: []string{"2002"}}, want: MatchUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := evalCondition(tt.cond, claim)
			if got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMatchTrustAllowAndDeny(t *testing.T) {
	t.Parallel()

	role := CloudRole{
		ARN: StringField{Value: "arn:aws:iam::123456789012:role/payments-deploy"},
		Trust: TrustPolicy{Statements: []TrustStatement{{
			Effect:     "Allow",
			Principals: Principal{Federated: []string{"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}},
			Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
			Conditions: []Condition{
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:aud", Values: []string{"sts.amazonaws.com"}},
				{Operator: "StringEquals", Key: "token.actions.githubusercontent.com:sub", Values: []string{"repo:example-org@1001/payments-api@2002:environment:prod"}},
			},
		}}},
	}
	providers := []OIDCProvider{{
		ARN:       StringField{Value: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
		ClientIDs: StringListField{Values: []string{"sts.amazonaws.com"}},
	}}
	allow := MatchTrust(role, ClaimSet{Sub: "repo:example-org@1001/payments-api@2002:environment:prod", Aud: "sts.amazonaws.com"}, providers)
	if allow.Result != MatchAllow {
		t.Fatalf("allow = %+v", allow)
	}
	deny := MatchTrust(role, ClaimSet{Sub: "repo:example-org/payments-api:environment:prod", Aud: "sts.amazonaws.com"}, providers)
	if deny.Result != MatchDeny {
		t.Fatalf("deny = %+v", deny)
	}
}
