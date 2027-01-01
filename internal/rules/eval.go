package rules

import (
	"fmt"
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// Finding is one rule result.
type Finding struct {
	RuleID          string               `json:"rule_id"`
	Severity        Severity             `json:"severity"`
	Match           graph.MatchResult    `json:"match"`
	Description     string               `json:"description"`
	Fix             string               `json:"fix,omitempty"`
	RoleARN         string               `json:"role_arn,omitempty"`
	Repository      string               `json:"repository,omitempty"`
	Workflow        string               `json:"workflow,omitempty"`
	Job             string               `json:"job,omitempty"`
	Evidence        string               `json:"evidence,omitempty"`
	Reason          string               `json:"reason,omitempty"`
	PermissionClass graph.PrivilegeClass `json:"permission_class,omitempty"`
	BaselineState   string               `json:"baseline_state,omitempty"`
}

// Evaluate runs the MVP rules over collected inventory and role matches.
func Evaluate(github graph.GitHubInventory, aws graph.Inventory, matches []graph.RoleMatch) []Finding {
	var out []Finding
	out = append(out, trustPolicyRules(aws, github)...)
	out = append(out, subjectAmbiguityRules(aws, github)...)
	out = append(out, matchRules(github, aws, matches)...)
	out = append(out, orphanRules(aws, matches)...)
	return stampRepository(out, github.Repository.FullName())
}

func stampRepository(findings []Finding, repo string) []Finding {
	if repo == "" {
		return findings
	}
	for i := range findings {
		if findings[i].Repository == "" {
			findings[i].Repository = repo
		}
	}
	return findings
}

func trustPolicyRules(aws graph.Inventory, github graph.GitHubInventory) []Finding {
	var out []Finding
	for _, role := range aws.Roles {
		if role.Trust.Unknown {
			out = append(out, Finding{
				RuleID:      "AT010",
				Severity:    SeverityInfo,
				Match:       graph.MatchUnknown,
				Description: "Role trust policy is unknown",
				RoleARN:     role.ARN.Value,
				Reason:      role.Trust.Reason,
			})
			continue
		}
		for _, stmt := range role.Trust.Statements {
			if !githubPrincipal(stmt) {
				continue
			}
			if strings.EqualFold(stmt.Effect, "Allow") {
				if missingOrStar(stmt, "sub") {
					out = append(out, finding("AT001", SeverityHigh, graph.MatchAllow, role, stmt,
						"GitHub OIDC principal has a missing or unconstrained sub",
						"Pin token.actions.githubusercontent.com:sub to the intended repository and context."))
				}
				if missingOrStar(stmt, "aud") {
					out = append(out, finding("AT002", SeverityHigh, graph.MatchAllow, role, stmt,
						"GitHub OIDC principal has a missing or unconstrained aud",
						"Pin token.actions.githubusercontent.com:aud to the audience the workflow requests."))
				}
				if broad, pattern := broadSub(stmt); broad {
					out = append(out, finding("AT003", SeverityHigh, graph.MatchAllow, role, stmt,
						"sub wildcard is broader than one repository, ref, or environment",
						"Replace "+pattern+" with an exact subject for the intended deploy path."))
				}
				if mismatch, reason := subjectMismatch(stmt, github.Repository); mismatch {
					id := "AT005"
					sev := SeverityMedium
					if renamedOrDeleted(stmt, github.Repository) {
						id = "AT004"
						sev = SeverityHigh
					}
					out = append(out, finding(id, sev, graph.MatchDeny, role, stmt, reason,
						"Update the trust policy to the repository's current sub_claim_prefix."))
				}
			}
			if stmt.NotPrincipals.Wildcard || len(stmt.NotPrincipals.Federated) > 0 || len(stmt.NotActions) > 0 || negatedSub(stmt) {
				out = append(out, finding("AT014", SeverityHigh, graph.MatchAllow, role, stmt,
					"Trust policy uses NotPrincipal, NotAction, or a negated subject condition",
					"Replace negated trust conditions with exact positive sub and aud checks."))
			}
		}
		out = append(out, audienceProviderRules(role, aws.Providers)...)
	}
	return out
}

func matchRules(github graph.GitHubInventory, aws graph.Inventory, matches []graph.RoleMatch) []Finding {
	var out []Finding
	allowedJobs := map[string]int{}
	for _, match := range matches {
		if match.Result == graph.MatchUnknown {
			sev := SeverityInfo
			out = append(out, Finding{
				RuleID:      "AT010",
				Severity:    sev,
				Match:       graph.MatchUnknown,
				Description: "Match result is unknown",
				RoleARN:     match.RoleARN,
				Workflow:    match.Claim.WorkflowPath,
				Job:         match.Claim.JobID,
				Reason:      match.Reason,
				Evidence:    evidence(match),
			})
		}
		if match.Result != graph.MatchAllow {
			continue
		}
		allowedJobs[match.RoleARN]++
		if match.Claim.Environment != "" {
			env, known := findEnvironment(github, match.Claim.Environment)
			if !known {
				out = append(out, Finding{
					RuleID:      "AT010",
					Severity:    SeverityInfo,
					Match:       graph.MatchUnknown,
					Description: "Environment protection was not collected",
					RoleARN:     match.RoleARN,
					Workflow:    match.Claim.WorkflowPath,
					Job:         match.Claim.JobID,
					Evidence:    evidence(match),
					Reason:      "environment " + match.Claim.Environment + " is missing",
				})
			} else {
				if env.AutoCreated || !env.Collected {
					out = append(out, Finding{
						RuleID:      "AT013",
						Severity:    SeverityHigh,
						Match:       graph.MatchAllow,
						Description: "Environment was auto-created or is absent and has no protection rules",
						Fix:         "Create the environment with required reviewers before the workflow can mint its subject.",
						RoleARN:     match.RoleARN,
						Workflow:    match.Claim.WorkflowPath,
						Job:         match.Claim.JobID,
						Evidence:    evidence(match),
					})
				}
				if env.RequiredReviewers && env.PreventSelfReview && !env.CanAdminsBypassKnown {
					out = append(out, Finding{
						RuleID:      "AT010",
						Severity:    SeverityInfo,
						Match:       graph.MatchUnknown,
						Description: "Environment administrator bypass was not collected",
						RoleARN:     match.RoleARN,
						Workflow:    match.Claim.WorkflowPath,
						Job:         match.Claim.JobID,
						Evidence:    evidence(match),
						Reason:      "environment " + match.Claim.Environment + " can_admins_bypass is unknown",
					})
				} else if !env.RequiredReviewers || env.CanAdminsBypass || (env.RequiredReviewers && !env.PreventSelfReview) {
					out = append(out, Finding{
						RuleID:      "AT006",
						Severity:    SeverityHigh,
						Match:       graph.MatchAllow,
						Description: "Environment subject is not gated by required reviewers, or admins can bypass, or self-review is allowed",
						Fix:         "Require reviewers, prevent self-review, and disable administrator bypass on the environment.",
						RoleARN:     match.RoleARN,
						Workflow:    match.Claim.WorkflowPath,
						Job:         match.Claim.JobID,
						Evidence:    evidence(match),
					})
				}
			}
		}
		if match.Claim.Environment == "" && strings.Contains(match.Claim.Sub, ":ref:") {
			if !refProtected(github, match.Claim.Ref) {
				sev := SeverityHigh
				matchResult := graph.MatchAllow
				reason := ""
				if protectionsUnknown(github) {
					sev = SeverityInfo
					matchResult = graph.MatchUnknown
					reason = "branch protection or rulesets were not collected"
				}
				out = append(out, Finding{
					RuleID:      "AT007",
					Severity:    sev,
					Match:       matchResult,
					Description: "Ref subject is not covered by rulesets or branch protection",
					Fix:         "Protect the trusted branch or tag with required reviews and restricted pushes.",
					RoleARN:     match.RoleARN,
					Workflow:    match.Claim.WorkflowPath,
					Job:         match.Claim.JobID,
					Evidence:    evidence(match),
					Reason:      reason,
				})
			}
		}
		if match.Claim.UntrustedTrigger {
			out = append(out, Finding{
				RuleID:      "AT008",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "Untrusted trigger can reach a job with id-token: write that matches a role",
				Fix:         "Do not grant id-token: write on pull_request_target, workflow_run, or issue_comment jobs that execute untrusted content.",
				RoleARN:     match.RoleARN,
				Workflow:    match.Claim.WorkflowPath,
				Job:         match.Claim.JobID,
				Evidence:    evidence(match),
			})
		}
		if defaultBranchEvent(match.Claim.Event) && match.Claim.Environment == "" {
			out = append(out, Finding{
				RuleID:      "AT011",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "Default-branch event can mint a branch subject that a trust policy accepts",
				Fix:         "Pin the deploy job to a protected environment, and do not grant id-token: write on workflow_run, issue_comment, or schedule jobs.",
				RoleARN:     match.RoleARN,
				Workflow:    match.Claim.WorkflowPath,
				Job:         match.Claim.JobID,
				Evidence:    evidence(match),
			})
		}
		if match.Claim.JobID != "" && !intendedDeployJob(match.Claim) {
			out = append(out, Finding{
				RuleID:      "AT012",
				Severity:    SeverityMedium,
				Match:       graph.MatchAllow,
				Description: "Job with id-token: write matches a role and is not the intended deploy path",
				Fix:         "Grant id-token: write only on the deploy job.",
				RoleARN:     match.RoleARN,
				Workflow:    match.Claim.WorkflowPath,
				Job:         match.Claim.JobID,
				Evidence:    evidence(match),
			})
		}
	}
	_ = allowedJobs
	_ = aws
	return out
}

// OrphanFindings reports GitHub-trusted roles that no collected claim set allowed.
func OrphanFindings(aws graph.Inventory, matches []graph.RoleMatch) []Finding {
	return orphanRules(aws, matches)
}

func orphanRules(aws graph.Inventory, matches []graph.RoleMatch) []Finding {
	var out []Finding
	for _, role := range aws.Roles {
		if !roleTrustsGitHub(role) {
			continue
		}
		allowed := false
		unknown := false
		for _, match := range matches {
			if match.RoleARN != role.ARN.Value && role.ARN.Value != "" {
				continue
			}
			if match.Result == graph.MatchAllow {
				allowed = true
			}
			if match.Result == graph.MatchUnknown {
				unknown = true
			}
		}
		if !allowed && unknown {
			out = append(out, Finding{
				RuleID:      "AT010",
				Severity:    SeverityInfo,
				Match:       graph.MatchUnknown,
				Description: "Cannot prove whether any workflow can assume this role",
				RoleARN:     role.ARN.Value,
			})
			continue
		}
		if !allowed {
			out = append(out, Finding{
				RuleID:      "AT009",
				Severity:    SeverityLow,
				Match:       graph.MatchDeny,
				Description: "Role is trusted by GitHub OIDC but matched by no collected workflow",
				Fix:         "Remove leftover trust or restore the intended workflow.",
				RoleARN:     role.ARN.Value,
			})
		}
	}
	return out
}

func audienceProviderRules(role graph.CloudRole, providers []graph.OIDCProvider) []Finding {
	var out []Finding
	for _, provider := range providers {
		if provider.ClientIDs.Unknown {
			continue
		}
		if len(provider.ClientIDs.Values) > 1 {
			out = append(out, Finding{
				RuleID:      "AT002",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "OIDC provider client IDs accept more than one audience",
				Fix:         "Register only the audience the deploy workflow requests.",
				RoleARN:     role.ARN.Value,
				Evidence:    strings.Join(provider.ClientIDs.Values, ","),
			})
		}
	}
	return out
}

func finding(id string, sev Severity, match graph.MatchResult, role graph.CloudRole, stmt graph.TrustStatement, desc, fix string) Finding {
	return Finding{
		RuleID:      id,
		Severity:    sev,
		Match:       match,
		Description: desc,
		Fix:         fix,
		RoleARN:     role.ARN.Value,
		Evidence:    stmt.Sid,
	}
}

func githubPrincipal(stmt graph.TrustStatement) bool {
	if stmt.Principals.Wildcard {
		return true
	}
	for _, fed := range stmt.Principals.Federated {
		if strings.Contains(fed, "token.actions.githubusercontent.com") || fed == "*" {
			return true
		}
	}
	return false
}

func missingOrStar(stmt graph.TrustStatement, claim string) bool {
	found := false
	for _, cond := range stmt.Conditions {
		key := cond.Key
		if !strings.HasSuffix(key, ":"+claim) && key != claim {
			continue
		}
		found = true
		for _, value := range cond.Values {
			if value == "*" {
				return true
			}
		}
	}
	return !found
}

func broadSub(stmt graph.TrustStatement) (bool, string) {
	for _, cond := range stmt.Conditions {
		if !strings.Contains(cond.Key, "sub") {
			continue
		}
		if !strings.Contains(cond.Operator, "Like") && !strings.Contains(cond.Operator, "Equals") {
			continue
		}
		for _, value := range cond.Values {
			if strings.Contains(value, "*") {
				return true, value
			}
		}
	}
	return false, ""
}

func subjectMismatch(stmt graph.TrustStatement, repo graph.Repository) (bool, string) {
	if !repo.SubjectKnown || repo.SubClaimPrefix == "" {
		return false, ""
	}
	for _, cond := range stmt.Conditions {
		if !strings.Contains(cond.Key, ":sub") && cond.Key != "sub" {
			continue
		}
		for _, value := range cond.Values {
			if strings.Contains(value, "*") {
				continue
			}
			if strings.HasPrefix(value, repo.SubClaimPrefix+":") || value == repo.SubClaimPrefix {
				continue
			}
			if strings.HasPrefix(value, "repo:") {
				return true, fmt.Sprintf("trust sub %s does not match current prefix %s", value, repo.SubClaimPrefix)
			}
		}
	}
	return false, ""
}

func renamedOrDeleted(stmt graph.TrustStatement, repo graph.Repository) bool {
	for _, cond := range stmt.Conditions {
		if !strings.Contains(cond.Key, "sub") {
			continue
		}
		for _, value := range cond.Values {
			name := repoNameFromSub(value)
			if name != "" && repo.FullName() != "" && !strings.EqualFold(name, repo.FullName()) {
				return true
			}
		}
	}
	return false
}

func repoNameFromSub(sub string) string {
	sub = strings.TrimPrefix(sub, "repo:")
	if i := strings.Index(sub, ":"); i >= 0 {
		sub = sub[:i]
	}
	if i := strings.Index(sub, "@"); i >= 0 {
		owner := sub[:i]
		rest := sub[i+1:]
		if j := strings.Index(rest, "/"); j >= 0 {
			repo := rest[j+1:]
			if k := strings.Index(repo, "@"); k >= 0 {
				repo = repo[:k]
			}
			return owner + "/" + repo
		}
	}
	return sub
}

func negatedSub(stmt graph.TrustStatement) bool {
	for _, cond := range stmt.Conditions {
		if strings.Contains(cond.Key, "sub") && strings.Contains(cond.Operator, "Not") {
			return true
		}
	}
	return false
}

func findEnvironment(github graph.GitHubInventory, name string) (graph.Environment, bool) {
	for _, env := range github.Environments {
		if strings.EqualFold(env.Name, name) {
			return env, env.Collected
		}
	}
	// Missing environment payloads are unknown. An absent name is auto-created
	// only after the environment list itself was collected.
	if environmentsUnknown(github) {
		return graph.Environment{Name: name}, false
	}
	return graph.Environment{Name: name, AutoCreated: true, Collected: true}, true
}

func environmentsUnknown(github graph.GitHubInventory) bool {
	for _, missing := range github.Missing {
		if missing == "environments" {
			return true
		}
	}
	return false
}

func refProtected(github graph.GitHubInventory, ref string) bool {
	branch := strings.TrimPrefix(ref, "refs/heads/")
	for _, prot := range github.Protections {
		if !prot.Collected {
			continue
		}
		if prot.Pattern == branch || prot.Pattern == ref || prot.Pattern == "~DEFAULT_BRANCH" || prot.Pattern == "refs/heads/"+branch {
			return prot.RequiredReviews || prot.RestrictPushes
		}
	}
	return false
}

func protectionsUnknown(github graph.GitHubInventory) bool {
	for _, missing := range github.Missing {
		if strings.Contains(missing, "ruleset") || strings.Contains(missing, "branch") {
			return true
		}
	}
	return len(github.Protections) == 0 && len(github.Missing) > 0
}

func defaultBranchEvent(event string) bool {
	switch event {
	case "workflow_run", "issue_comment", "schedule":
		return true
	default:
		return false
	}
}

func intendedDeployJob(claim graph.ClaimSet) bool {
	if claim.Environment != "" {
		return true
	}
	id := strings.ToLower(claim.JobID)
	return id == "deploy" || id == "release"
}

func roleTrustsGitHub(role graph.CloudRole) bool {
	for _, stmt := range role.Trust.Statements {
		if githubPrincipal(stmt) {
			return true
		}
	}
	return false
}

func evidence(match graph.RoleMatch) string {
	parts := []string{match.Claim.WorkflowPath, match.Claim.JobID, match.Claim.Event, match.Claim.Sub, match.RoleARN}
	return strings.Join(parts, " ")
}
