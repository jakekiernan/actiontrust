package graph

import (
	"strings"
)

const githubOIDCHost = "token.actions.githubusercontent.com"

// MatchTrust evaluates one predicted claim set against a role trust policy.
func MatchTrust(role CloudRole, claim ClaimSet, providers []OIDCProvider) RoleMatch {
	out := RoleMatch{RoleARN: role.ARN.Value, Claim: claim}
	if role.Trust.Unknown {
		out.Result = MatchUnknown
		out.Reason = role.Trust.Reason
		return out
	}
	if claim.ReachabilityUnknown {
		out.Result = MatchUnknown
		out.Reason = claim.ReachabilityReason
		return out
	}

	providerResult, providerReason := providerAccepts(claim, providers)
	if providerResult == MatchDeny {
		out.Result = MatchDeny
		out.Reason = providerReason
		return out
	}

	var allowed bool
	var unknownReason string
	for _, stmt := range role.Trust.Statements {
		result, reason := evalStatement(stmt, claim, providers)
		if strings.EqualFold(stmt.Effect, "Deny") {
			switch result {
			case MatchAllow:
				out.Result = MatchDeny
				out.Reason = "explicit deny"
				return out
			case MatchUnknown:
				if unknownReason == "" {
					unknownReason = reason
				}
			}
			continue
		}
		if !strings.EqualFold(stmt.Effect, "Allow") {
			if unknownReason == "" {
				unknownReason = "statement effect is not Allow or Deny"
			}
			continue
		}
		switch result {
		case MatchAllow:
			allowed = true
		case MatchUnknown:
			if unknownReason == "" {
				unknownReason = reason
			}
		}
	}

	if allowed && unknownReason == "" && providerResult == MatchAllow {
		out.Result = MatchAllow
		return out
	}
	if allowed && (unknownReason != "" || providerResult == MatchUnknown) {
		out.Result = MatchUnknown
		if unknownReason != "" {
			out.Reason = unknownReason
		} else {
			out.Reason = providerReason
		}
		return out
	}
	if unknownReason != "" || providerResult == MatchUnknown {
		out.Result = MatchUnknown
		if unknownReason != "" {
			out.Reason = unknownReason
		} else {
			out.Reason = providerReason
		}
		return out
	}
	out.Result = MatchDeny
	out.Reason = "no allow statement matched"
	return out
}

func providerAccepts(claim ClaimSet, providers []OIDCProvider) (MatchResult, string) {
	if len(providers) == 0 {
		return MatchUnknown, "OIDC provider client IDs were not collected"
	}
	if claim.AudUnknown || claim.Aud == "" {
		return MatchUnknown, "audience is unknown"
	}
	known := false
	for _, provider := range providers {
		if provider.ClientIDs.Unknown {
			return MatchUnknown, "OIDC provider client IDs are unknown"
		}
		if len(provider.ClientIDs.Values) == 0 {
			continue
		}
		known = true
		for _, id := range provider.ClientIDs.Values {
			if id == claim.Aud {
				return MatchAllow, ""
			}
		}
	}
	if !known {
		return MatchUnknown, "OIDC provider client IDs were not collected"
	}
	return MatchDeny, "audience is not registered on the OIDC provider"
}

func evalStatement(stmt TrustStatement, claim ClaimSet, providers []OIDCProvider) (MatchResult, string) {
	principal, reason := matchPrincipal(stmt.Principals, providers)
	if principal == MatchDeny {
		return MatchDeny, reason
	}
	notPrincipal, _ := matchPrincipal(stmt.NotPrincipals, providers)
	if notPrincipal == MatchAllow {
		return MatchDeny, "NotPrincipal matched the GitHub OIDC provider"
	}
	action, reason := matchAction(stmt)
	if action == MatchDeny {
		return MatchDeny, reason
	}

	unknown := principal == MatchUnknown || notPrincipal == MatchUnknown || action == MatchUnknown
	unknownReason := reason
	for _, cond := range stmt.Conditions {
		result, condReason := evalCondition(cond, claim)
		switch result {
		case MatchDeny:
			return MatchDeny, condReason
		case MatchUnknown:
			unknown = true
			if unknownReason == "" {
				unknownReason = condReason
			}
		}
	}
	if unknown {
		if unknownReason == "" {
			unknownReason = "statement could not be fully evaluated"
		}
		return MatchUnknown, unknownReason
	}
	return MatchAllow, ""
}

func matchPrincipal(p Principal, providers []OIDCProvider) (MatchResult, string) {
	if p.Wildcard {
		return MatchAllow, ""
	}
	if len(p.Federated) == 0 && len(p.AWS) == 0 && len(p.Service) == 0 {
		return MatchDeny, "principal does not name the GitHub OIDC provider"
	}
	unknown := false
	for _, fed := range p.Federated {
		if fed == "*" || strings.Contains(fed, githubOIDCHost) {
			return MatchAllow, ""
		}
		matched := false
		for _, provider := range providers {
			if provider.ARN.Known() && provider.ARN.Value == fed {
				matched = true
				break
			}
		}
		if matched {
			return MatchAllow, ""
		}
		if strings.Contains(fed, "oidc-provider/") {
			continue
		}
		unknown = true
	}
	if unknown {
		return MatchUnknown, "federated principal could not be bound to a collected provider"
	}
	return MatchDeny, "principal does not name the GitHub OIDC provider"
}

func matchAction(stmt TrustStatement) (MatchResult, string) {
	const assume = "sts:AssumeRoleWithWebIdentity"
	if len(stmt.NotActions) > 0 {
		for _, action := range stmt.NotActions {
			if actionMatch(action, assume) {
				return MatchDeny, "NotAction excludes AssumeRoleWithWebIdentity"
			}
		}
		return MatchAllow, ""
	}
	if len(stmt.Actions) == 0 {
		return MatchUnknown, "statement has no Action or NotAction"
	}
	for _, action := range stmt.Actions {
		if actionMatch(action, assume) {
			return MatchAllow, ""
		}
	}
	return MatchDeny, "statement does not allow AssumeRoleWithWebIdentity"
}

func actionMatch(pattern, action string) bool {
	if pattern == "*" || strings.EqualFold(pattern, action) {
		return true
	}
	return likeMatch(pattern, action, true)
}

func evalCondition(cond Condition, claim ClaimSet) (MatchResult, string) {
	op := cond.Operator
	ifExists := strings.HasSuffix(op, "IfExists")
	op = strings.TrimSuffix(op, "IfExists")

	value, present, known, reason := claimValue(cond.Key, claim)
	if !known {
		return MatchUnknown, reason
	}
	if !present {
		switch op {
		case "Null":
			return boolResult(nullWantAbsent(cond.Values)), "Null check"
		case "StringEquals", "StringLike", "StringEqualsIgnoreCase":
			if ifExists {
				return MatchAllow, ""
			}
			return MatchDeny, cond.Key + " is absent"
		case "StringNotEquals", "StringNotLike", "StringNotEqualsIgnoreCase":
			// IAM: a negated operator is true when the key is absent.
			return MatchAllow, ""
		default:
			return MatchUnknown, "unsupported condition operator " + cond.Operator
		}
	}
	if ifExists && op == "Null" {
		return MatchUnknown, "unsupported condition operator " + cond.Operator
	}

	switch op {
	case "Null":
		return boolResult(!nullWantAbsent(cond.Values)), "Null check"
	case "StringEquals":
		return boolResult(anyEqual(cond.Values, value, false)), cond.Key
	case "StringEqualsIgnoreCase":
		return boolResult(anyEqual(cond.Values, value, true)), cond.Key
	case "StringNotEquals":
		// Multiple values are NOR: the key must match none of them.
		return boolResult(!anyEqual(cond.Values, value, false)), cond.Key
	case "StringNotEqualsIgnoreCase":
		return boolResult(!anyEqual(cond.Values, value, true)), cond.Key
	case "StringLike":
		return boolResult(anyLike(cond.Values, value, false)), cond.Key
	case "StringNotLike":
		return boolResult(!anyLike(cond.Values, value, false)), cond.Key
	default:
		return MatchUnknown, "unsupported condition operator " + cond.Operator
	}
}

func claimValue(key string, claim ClaimSet) (string, bool, bool, string) {
	key = strings.TrimPrefix(key, githubOIDCHost+":")
	switch key {
	case "sub":
		if claim.SubUnknown {
			return "", false, false, claim.SubReason
		}
		if claim.Sub == "" {
			return "", false, true, ""
		}
		return claim.Sub, true, true, ""
	case "aud":
		if claim.AudUnknown {
			return "", false, false, claim.AudReason
		}
		if claim.Aud == "" {
			return "", false, true, ""
		}
		return claim.Aud, true, true, ""
	case "repository_id":
		if claim.RepositoryID == "" {
			return "", false, false, "repository_id was not collected"
		}
		return claim.RepositoryID, true, true, ""
	case "repository_owner_id":
		if claim.RepositoryOwnerID == "" {
			return "", false, false, "repository_owner_id was not collected"
		}
		return claim.RepositoryOwnerID, true, true, ""
	case "ref":
		return optionalClaim(claim.Ref)
	case "environment":
		return optionalClaim(claim.Environment)
	case "job_workflow_ref":
		return optionalClaim(claim.JobWorkflowRef)
	case "workflow":
		return optionalClaim(claim.WorkflowName)
	case "repository":
		if claim.Repository == "" {
			return "", false, false, "repository was not collected"
		}
		return claim.Repository, true, true, ""
	case "event_name", "actor", "actor_id", "enterprise_id":
		return "", false, false, "claim " + key + " was not predicted"
	default:
		return "", false, false, "unsupported condition key " + key
	}
}

func optionalClaim(value string) (string, bool, bool, string) {
	if value == "" {
		return "", false, true, ""
	}
	return value, true, true, ""
}

func anyEqual(values []string, got string, fold bool) bool {
	for _, value := range values {
		if fold && strings.EqualFold(value, got) {
			return true
		}
		if !fold && value == got {
			return true
		}
	}
	return false
}

func anyLike(values []string, got string, fold bool) bool {
	for _, value := range values {
		if likeMatch(value, got, fold) {
			return true
		}
	}
	return false
}

func likeMatch(pattern, value string, fold bool) bool {
	if fold {
		pattern = strings.ToLower(pattern)
		value = strings.ToLower(value)
	}
	return likeAt(pattern, value)
}

func likeAt(pattern, value string) bool {
	for len(pattern) > 0 {
		switch pattern[0] {
		case '*':
			pattern = pattern[1:]
			if len(pattern) == 0 {
				return true
			}
			for i := 0; i <= len(value); i++ {
				if likeAt(pattern, value[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(value) == 0 {
				return false
			}
			pattern = pattern[1:]
			value = value[1:]
		default:
			if len(value) == 0 || pattern[0] != value[0] {
				return false
			}
			pattern = pattern[1:]
			value = value[1:]
		}
	}
	return len(value) == 0
}

func nullWantAbsent(values []string) bool {
	for _, value := range values {
		if strings.EqualFold(value, "true") {
			return true
		}
	}
	return false
}

func boolResult(ok bool) MatchResult {
	if ok {
		return MatchAllow
	}
	return MatchDeny
}
