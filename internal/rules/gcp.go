package rules

import (
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// EvaluateGCP reports Workload Identity Federation trust that is missing a
// repository pin or that grants impersonation to a broad principal set.
func EvaluateGCP(gcp graph.GCPInventory, github graph.GitHubInventory) []Finding {
	var out []Finding
	repo := github.Repository.FullName()
	for _, provider := range gcp.Providers {
		if provider.Issuer.Known() && provider.Issuer.Value != "" && !strings.Contains(provider.Issuer.Value, "token.actions.githubusercontent.com") {
			continue
		}
		if !provider.AttributeCondition.Known() {
			out = append(out, Finding{
				RuleID:      "AT010",
				Severity:    SeverityInfo,
				Match:       graph.MatchUnknown,
				Description: "GCP provider attribute_condition is unknown",
				Reason:      provider.AttributeCondition.Reason,
				Evidence:    provider.Address,
			})
			continue
		}
		cond := provider.AttributeCondition.Value
		if cond == "" {
			out = append(out, Finding{
				RuleID:      "GT001",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "GCP GitHub provider has no attribute_condition",
				Fix:         "Add an attribute_condition that pins assertion.repository or assertion.sub.",
				Evidence:    provider.Address,
			})
			continue
		}
		if !strings.Contains(cond, "repository") && !strings.Contains(cond, "sub") {
			out = append(out, Finding{
				RuleID:      "GT001",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "GCP GitHub provider condition does not pin repository or subject",
				Fix:         "Require assertion.repository == 'OWNER/REPO' or an exact assertion.sub.",
				Evidence:    provider.Address,
			})
		}
		if github.Repository.FullName() != "" && strings.Contains(cond, "repository") && !strings.Contains(cond, github.Repository.FullName()) {
			out = append(out, Finding{
				RuleID:      "GT002",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: "GCP provider condition does not name the scanned repository",
				Fix:         "Pin assertion.repository to " + github.Repository.FullName() + ".",
				Evidence:    provider.Address,
			})
		}
		for _, reason := range inspectGCPSubjects(cond) {
			out = append(out, Finding{
				RuleID:      "AT015",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: reason,
				Fix:         "Pin assertion.sub to an exact current-format subject with @ name/ID delimiters.",
				Evidence:    provider.Address + " " + cond,
			})
		}
	}
	for _, binding := range gcp.Bindings {
		if binding.Role != "" && binding.Role != "roles/iam.workloadIdentityUser" {
			continue
		}
		for _, member := range binding.Members {
			if strings.Contains(member, "principalSet:") && strings.Contains(member, "/*") {
				out = append(out, Finding{
					RuleID:      "GT003",
					Severity:    SeverityHigh,
					Match:       graph.MatchAllow,
					Description: "Service account impersonation is granted to a wildcard principal set",
					Fix:         "Bind roles/iam.workloadIdentityUser to a single attribute.repository or attribute.sub principal.",
					Evidence:    binding.Address + " " + member,
				})
			}
		}
	}
	return stampRepository(out, repo)
}
