package rules

import (
	"strings"
	"unicode"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// AT015 flags OIDC subject strings whose delimiters, wildcards, or mixed
// formats make a relying-party string match ambiguous.
//
// GitHub's default sub is a colon-separated concatenation. Relying parties
// compare that string literally. A delimiter that is also legal inside an
// owner or repository name cannot tell a name boundary from a name suffix.
// Boost Security documented that collision for the withdrawn hyphen-ID
// immutable format (Sleeper Squats): a legacy org named "<owner>-<owner_id>"
// minted the same sub a victim would emit after opting in. GitHub later
// switched the name/ID delimiter to "@", which cannot appear in those names.
// Colon remains the field separator, so an unencoded ":" inside a context
// value shifts field boundaries the same way.

func subjectAmbiguityRules(aws graph.Inventory, github graph.GitHubInventory) []Finding {
	var out []Finding
	repo := github.Repository
	if repo.SubjectKnown && repo.SubClaimPrefix != "" {
		if reason := inspectSubject(repo.SubClaimPrefix); reason != "" {
			out = append(out, Finding{
				RuleID:      "AT015",
				Severity:    SeverityHigh,
				Match:       graph.MatchAllow,
				Description: reason,
				Fix:         "Use the repository's current sub_claim_prefix with @ name/ID delimiters, encode ':' in claim values as %3A, and pin one exact subject.",
				Evidence:    repo.SubClaimPrefix,
			})
		}
	}
	if !repo.UseDefaultSubject && len(repo.IncludeClaimKeys) > 0 && !customSubjectHasRepo(repo.IncludeClaimKeys) {
		out = append(out, Finding{
			RuleID:      "AT015",
			Severity:    SeverityHigh,
			Match:       graph.MatchAllow,
			Description: "Custom OIDC subject template omits repository identity",
			Fix:         "Include the repo claim, or keep the default subject prefix, so sub cannot collide across repositories.",
			Evidence:    strings.Join(repo.IncludeClaimKeys, ","),
		})
	}

	for _, role := range aws.Roles {
		if role.Trust.Unknown {
			continue
		}
		for _, stmt := range role.Trust.Statements {
			if !githubPrincipal(stmt) || !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			values := subValues(stmt)
			if reason := mixedSubjectFormats(values); reason != "" {
				out = append(out, finding("AT015", SeverityHigh, graph.MatchAllow, role, stmt, reason,
					"Trust one subject format that matches the repository's current sub_claim_prefix."))
			}
			for _, value := range values {
				if reason := inspectSubject(value); reason != "" {
					out = append(out, finding("AT015", SeverityHigh, graph.MatchAllow, role, stmt, reason,
						"Replace the ambiguous sub with an exact current-format subject and @ name/ID delimiters."))
				}
			}
		}
	}
	return out
}

func inspectGCPSubjects(cond string) []string {
	var out []string
	for _, value := range quotedSubjects(cond) {
		if reason := inspectSubject(value); reason != "" {
			out = append(out, reason)
		}
	}
	if reason := mixedSubjectFormats(quotedSubjects(cond)); reason != "" {
		out = append(out, reason)
	}
	return out
}

func inspectSubject(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return ""
	}
	identity, context, ok := splitRepoSubject(value)
	if !ok {
		if strings.Contains(value, "repo:") {
			identity, context, ok = splitRepoSubject(value[strings.Index(value, "repo:"):])
		}
		if !ok {
			return ""
		}
	}
	if reason := identityAmbiguity(identity); reason != "" {
		return reason
	}
	if reason := contextAmbiguity(context); reason != "" {
		return reason
	}
	return ""
}

func splitRepoSubject(value string) (identity, context string, ok bool) {
	if !strings.HasPrefix(value, "repo:") {
		return "", "", false
	}
	rest := strings.TrimPrefix(value, "repo:")
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return rest, "", true
	}
	after := rest[slash+1:]
	colon := indexUnencodedColon(after)
	if colon < 0 {
		return rest, "", true
	}
	return rest[:slash+1+colon], after[colon+1:], true
}

func identityAmbiguity(identity string) string {
	if identity == "" {
		return ""
	}
	if strings.ContainsAny(identity, "*?") {
		return "sub wildcard is broader than one repository, ref, or environment boundary"
	}
	owner, repo, ok := splitIdentity(identity)
	if !ok {
		if strings.Contains(identity, ":") {
			return "OIDC subject uses a colon as a name or ID delimiter"
		}
		return "OIDC subject identity is missing an owner/repository boundary"
	}
	if strings.Contains(owner, ":") || strings.Contains(repo, ":") {
		return "OIDC subject uses a colon as a name or ID delimiter"
	}
	if hyphenIDSegment(owner) || hyphenIDSegment(repo) {
		// Hyphen is legal in GitHub names, so "<name>-<digits>" is either a
		// withdrawn immutable delimiter or a literal legacy name.
		return "OIDC subject uses a hyphen name/ID delimiter that a legacy name can collide with"
	}
	if atCount(owner) > 1 || atCount(repo) > 1 {
		return "OIDC subject name/ID delimiter is ambiguous"
	}
	if strings.Contains(owner, "@") != strings.Contains(repo, "@") {
		return "OIDC subject mixes legacy and immutable name/ID delimiters"
	}
	return ""
}

func contextAmbiguity(context string) string {
	if context == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(context, "environment:"):
		if strings.Contains(strings.TrimPrefix(context, "environment:"), ":") {
			return "OIDC subject context contains an unencoded colon"
		}
	case strings.HasPrefix(context, "ref:"):
		ref := strings.TrimPrefix(context, "ref:")
		if extraColonInRef(ref) {
			return "OIDC subject context contains an unencoded colon"
		}
	case context == "pull_request":
		return ""
	default:
		if strings.Contains(context, ":") && !knownContext(context) {
			return "OIDC subject context contains an unencoded colon"
		}
	}
	return ""
}

func extraColonInRef(ref string) bool {
	switch {
	case strings.HasPrefix(ref, "refs/heads/"):
		return strings.Contains(strings.TrimPrefix(ref, "refs/heads/"), ":")
	case strings.HasPrefix(ref, "refs/tags/"):
		return strings.Contains(strings.TrimPrefix(ref, "refs/tags/"), ":")
	case strings.HasPrefix(ref, "refs/pull/"):
		return strings.Contains(strings.TrimPrefix(ref, "refs/pull/"), ":")
	default:
		return strings.Contains(ref, ":")
	}
}

func knownContext(context string) bool {
	return context == "pull_request" ||
		strings.HasPrefix(context, "environment:") ||
		strings.HasPrefix(context, "ref:") ||
		strings.HasPrefix(context, "job_workflow_ref:")
}

func splitIdentity(identity string) (owner, repo string, ok bool) {
	slash := strings.Index(identity, "/")
	if slash <= 0 || slash == len(identity)-1 {
		return "", "", false
	}
	return identity[:slash], identity[slash+1:], true
}

func hyphenIDSegment(segment string) bool {
	if segment == "" || strings.Contains(segment, "@") || strings.ContainsAny(segment, "*?") {
		return false
	}
	i := strings.LastIndex(segment, "-")
	if i <= 0 || i == len(segment)-1 {
		return false
	}
	for _, r := range segment[i+1:] {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func atCount(segment string) int {
	return strings.Count(segment, "@")
}

func indexUnencodedColon(value string) int {
	return strings.Index(value, ":")
}

func subValues(stmt graph.TrustStatement) []string {
	var out []string
	for _, cond := range stmt.Conditions {
		if !strings.Contains(cond.Key, "sub") {
			continue
		}
		out = append(out, cond.Values...)
	}
	return out
}

func mixedSubjectFormats(values []string) string {
	var legacy, immutable, hyphen bool
	for _, value := range values {
		identity, _, ok := splitRepoSubject(value)
		if !ok {
			continue
		}
		owner, repo, split := splitIdentity(identity)
		if !split {
			if strings.ContainsAny(identity, "*?") && !strings.Contains(identity, "@") {
				legacy = true
			}
			continue
		}
		switch {
		case hyphenIDSegment(owner) || hyphenIDSegment(repo):
			hyphen = true
		case strings.Contains(owner, "@") || strings.Contains(repo, "@"):
			immutable = true
		default:
			legacy = true
		}
	}
	if hyphen && (legacy || immutable) {
		return "Trust policy mixes a hyphen-delimited subject with another subject format"
	}
	if legacy && immutable {
		for _, value := range values {
			if strings.ContainsAny(value, "*?") {
				return "Trust policy wildcard can match both legacy and immutable subject formats"
			}
		}
	}
	return ""
}

func customSubjectHasRepo(keys []string) bool {
	for _, key := range keys {
		if key == "repo" || key == "repository" {
			return true
		}
	}
	return false
}

func quotedSubjects(cond string) []string {
	var out []string
	for {
		start := strings.Index(cond, "repo:")
		if start < 0 {
			return out
		}
		rest := cond[start:]
		end := len(rest)
		for i, r := range rest {
			if r == '\'' || r == '"' || r == ' ' || r == ')' || r == ',' {
				end = i
				break
			}
		}
		out = append(out, rest[:end])
		cond = rest[end:]
	}
}
