package graph

import (
	"fmt"
	"strconv"
	"strings"
)

// EnumerateClaims predicts the OIDC tokens each workflow job can mint.
func EnumerateClaims(inv GitHubInventory) []ClaimSet {
	var out []ClaimSet
	for _, workflow := range inv.Workflows {
		for _, job := range workflow.Jobs {
			out = append(out, jobClaims(inv, workflow, job)...)
		}
	}
	return out
}

func jobClaims(inv GitHubInventory, workflow Workflow, job Job) []ClaimSet {
	write, unknown, reason := idTokenWrite(inv.Repository, workflow, job)
	if unknown {
		return []ClaimSet{baseClaim(inv, workflow, job, "", true, reason)}
	}
	if !write {
		return nil
	}

	var out []ClaimSet
	for _, trigger := range workflow.Triggers {
		claim := baseClaim(inv, workflow, job, trigger.Event, false, "")
		claim.UntrustedTrigger = untrustedEvent(trigger.Event)
		claim.ChecksOutUntrusted = job.ChecksOutUntrusted

		if trigger.Event == "pull_request" && !inv.Repository.ForkWriteTokensKnown {
			claim.ReachabilityUnknown = true
			claim.ReachabilityReason = "fork pull request token policy was not collected"
		}

		fillSubject(inv, job, trigger, &claim)
		fillAudience(inv, job, &claim)
		out = append(out, claim)
	}
	if len(workflow.Triggers) == 0 {
		claim := baseClaim(inv, workflow, job, "", true, "workflow has no triggers")
		fillAudience(inv, job, &claim)
		out = append(out, claim)
	}
	return out
}

func baseClaim(inv GitHubInventory, workflow Workflow, job Job, event string, unknown bool, reason string) ClaimSet {
	claim := ClaimSet{
		WorkflowPath:       workflow.Path,
		WorkflowName:       workflow.Name,
		JobID:              job.ID,
		Event:              event,
		Environment:        job.Environment,
		Repository:         inv.Repository.FullName(),
		JobWorkflowRef:     job.Uses,
		ChecksOutUntrusted: job.ChecksOutUntrusted,
		UntrustedTrigger:   untrustedEvent(event),
	}
	if inv.Repository.ID != 0 {
		claim.RepositoryID = strconv.FormatInt(inv.Repository.ID, 10)
	}
	if inv.Repository.OwnerID != 0 {
		claim.RepositoryOwnerID = strconv.FormatInt(inv.Repository.OwnerID, 10)
	}
	claim.Format = subjectFormat(inv.Repository)
	if unknown {
		claim.ReachabilityUnknown = true
		claim.ReachabilityReason = reason
		claim.SubUnknown = true
		claim.SubReason = reason
	}
	return claim
}

func fillSubject(inv GitHubInventory, job Job, trigger Trigger, claim *ClaimSet) {
	if !inv.Repository.SubjectKnown || inv.Repository.SubClaimPrefix == "" {
		claim.SubUnknown = true
		claim.SubReason = "OIDC subject prefix was not collected"
		return
	}
	if job.EnvironmentUnknown {
		claim.SubUnknown = true
		claim.SubReason = "job environment is an unresolved expression"
		return
	}
	if !inv.Repository.UseDefaultSubject && len(inv.Repository.IncludeClaimKeys) > 0 {
		sub, err := customSubject(inv.Repository, job, trigger, claim)
		if err != nil {
			claim.SubUnknown = true
			claim.SubReason = err.Error()
			return
		}
		claim.Sub = sub
		claim.Format = SubjectCustom
		return
	}

	prefix := inv.Repository.SubClaimPrefix
	switch {
	case job.Environment != "":
		claim.Sub = prefix + ":environment:" + encodeSubjectValue(job.Environment)
		claim.Ref = refForTrigger(inv.Repository, trigger)
	case trigger.Event == "pull_request":
		claim.Sub = prefix + ":pull_request"
		claim.Ref = "refs/pull/0/merge"
	case trigger.Event == "pull_request_target":
		// GitHub's OIDC reference does not publish this subject formula.
		claim.SubUnknown = true
		claim.SubReason = "pull_request_target subject is unverified without an environment"
		claim.Ref = defaultRef(inv.Repository)
	default:
		ref := refForTrigger(inv.Repository, trigger)
		if ref == "" {
			claim.SubUnknown = true
			claim.SubReason = "trigger ref could not be resolved"
			return
		}
		claim.Ref = ref
		claim.Sub = prefix + ":ref:" + encodeSubjectValue(ref)
	}
}

func fillAudience(inv GitHubInventory, job Job, claim *ClaimSet) {
	if job.AudienceKnown && job.Audience != "" {
		claim.Aud = job.Audience
		return
	}
	if job.AudienceKnown && job.Audience == "" && inv.Repository.Owner != "" {
		claim.Aud = "https://github.com/" + inv.Repository.Owner
		return
	}
	if job.Audience != "" {
		claim.Aud = job.Audience
		return
	}
	claim.AudUnknown = true
	claim.AudReason = "workflow audience was not collected"
}

func customSubject(repo Repository, job Job, trigger Trigger, claim *ClaimSet) (string, error) {
	parts := make([]string, 0, len(repo.IncludeClaimKeys)+1)
	parts = append(parts, repo.SubClaimPrefix)
	for _, key := range repo.IncludeClaimKeys {
		switch key {
		case "environment":
			if job.Environment == "" {
				return "", fmt.Errorf("custom subject needs environment")
			}
			parts = append(parts, "environment", encodeSubjectValue(job.Environment))
		case "ref":
			ref := refForTrigger(repo, trigger)
			if ref == "" {
				return "", fmt.Errorf("custom subject needs ref")
			}
			claim.Ref = ref
			parts = append(parts, "ref", encodeSubjectValue(ref))
		case "context":
			return "", fmt.Errorf("custom subject key context is not reconstructed")
		default:
			return "", fmt.Errorf("custom subject key %s was not collected", key)
		}
	}
	return strings.Join(parts, ":"), nil
}

func refForTrigger(repo Repository, trigger Trigger) string {
	switch trigger.Event {
	case "workflow_run", "issue_comment", "schedule", "workflow_dispatch":
		return defaultRef(repo)
	case "push":
		if len(trigger.Branches) == 1 && !strings.ContainsAny(trigger.Branches[0], "*?") {
			return "refs/heads/" + trigger.Branches[0]
		}
		if len(trigger.Tags) == 1 && !strings.ContainsAny(trigger.Tags[0], "*?") {
			return "refs/tags/" + trigger.Tags[0]
		}
		if len(trigger.Branches) == 0 && len(trigger.Tags) == 0 {
			return defaultRef(repo)
		}
		return defaultRef(repo)
	default:
		return defaultRef(repo)
	}
}

func defaultRef(repo Repository) string {
	if repo.DefaultBranch == "" {
		return ""
	}
	return "refs/heads/" + repo.DefaultBranch
}

func encodeSubjectValue(value string) string {
	return strings.ReplaceAll(value, ":", "%3A")
}

func subjectFormat(repo Repository) SubjectFormat {
	if !repo.SubjectKnown {
		return SubjectUnknown
	}
	if !repo.UseDefaultSubject && len(repo.IncludeClaimKeys) > 0 {
		return SubjectCustom
	}
	if repo.UseImmutableSubject || strings.Contains(repo.SubClaimPrefix, "@") {
		return SubjectImmutable
	}
	return SubjectLegacy
}

func idTokenWrite(repo Repository, workflow Workflow, job Job) (bool, bool, string) {
	perms, unknown, reason := effectivePermissions(repo, workflow, job)
	if unknown {
		return false, true, reason
	}
	return permissionWrite(perms, "id-token"), false, ""
}

func effectivePermissions(repo Repository, workflow Workflow, job Job) (Permissions, bool, string) {
	if job.Permissions.Unknown {
		return Permissions{}, true, job.Permissions.Reason
	}
	if job.Permissions.Set {
		return job.Permissions, false, ""
	}
	if workflow.Permissions.Unknown {
		return Permissions{}, true, workflow.Permissions.Reason
	}
	if workflow.Permissions.Set {
		return workflow.Permissions, false, ""
	}
	if !repo.PermissionsKnown {
		return Permissions{}, true, "default workflow permissions were not collected"
	}
	return Permissions{Set: true, All: repo.DefaultWorkflowPermissions}, false, ""
}

func permissionWrite(perms Permissions, scope string) bool {
	if perms.All == "write-all" || perms.All == "write" {
		return true
	}
	if perms.All == "read-all" || perms.All == "read" || perms.All == "none" {
		return false
	}
	return perms.Scopes[scope] == "write"
}

func untrustedEvent(event string) bool {
	switch event {
	case "pull_request_target", "workflow_run", "issue_comment", "pull_request_review", "pull_request_review_comment":
		return true
	default:
		return false
	}
}

// Correlate matches every predicted claim set against every collected role.
func Correlate(github GitHubInventory, aws Inventory) []RoleMatch {
	claims := EnumerateClaims(github)
	var out []RoleMatch
	for _, role := range aws.Roles {
		if len(claims) == 0 {
			out = append(out, RoleMatch{
				RoleARN: role.ARN.Value,
				Result:  MatchDeny,
				Reason:  "no workflow job can mint an OIDC token",
			})
			continue
		}
		for _, claim := range claims {
			out = append(out, MatchTrust(role, claim, aws.Providers))
		}
	}
	return out
}
