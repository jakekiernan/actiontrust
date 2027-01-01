package rules

import (
	"strings"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

// Rank classifies a role as admin, write, read, or unknown.
func Rank(role graph.CloudRole) graph.PrivilegeClass {
	if role.Permissions.Unknown {
		return ""
	}
	class := graph.PrivilegeClass("")
	unknown := false
	for _, managed := range role.Permissions.Managed {
		if managed.Document.PrivilegeClass != "" {
			class = maxClass(class, managed.Document.PrivilegeClass)
		}
		if managed.Document.Unknown && managed.Document.PrivilegeClass == "" {
			unknown = true
			continue
		}
		if !managed.Document.Unknown {
			class = maxClass(class, rankDocument(managed.Document))
		}
	}
	for _, inline := range role.Permissions.Inline {
		if inline.Document.Unknown {
			unknown = true
			continue
		}
		class = maxClass(class, rankDocument(inline.Document))
	}
	if class == "" && unknown {
		return ""
	}
	if class == "" {
		// No attached or inline policy was collected. Ranking that as read
		// would understate a role whose permissions are simply missing.
		if len(role.Permissions.Managed) == 0 && len(role.Permissions.Inline) == 0 {
			return ""
		}
		return graph.PrivilegeRead
	}
	return class
}

// RankFindings fills permission class on findings that name a role.
func RankFindings(findings []Finding, roles []graph.CloudRole) []Finding {
	byARN := map[string]graph.CloudRole{}
	for _, role := range roles {
		byARN[role.ARN.Value] = role
	}
	out := make([]Finding, len(findings))
	for i, finding := range findings {
		out[i] = finding
		if role, ok := byARN[finding.RoleARN]; ok {
			out[i].PermissionClass = Rank(role)
		}
	}
	return out
}

func rankDocument(doc graph.PolicyDocument) graph.PrivilegeClass {
	class := graph.PrivilegeRead
	for _, stmt := range doc.Statements {
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}
		if len(stmt.NotActions) > 0 || len(stmt.NotResources) > 0 {
			return ""
		}
		for _, action := range stmt.Actions {
			for _, resource := range stmt.Resources {
				class = maxClass(class, rankAction(action, resource))
			}
			if len(stmt.Resources) == 0 {
				class = maxClass(class, rankAction(action, "*"))
			}
		}
	}
	return class
}

func rankAction(action, resource string) graph.PrivilegeClass {
	action = strings.ToLower(action)
	if action == "*" && (resource == "*" || resource == "") {
		return graph.PrivilegeAdmin
	}
	if strings.HasPrefix(action, "iam:") && (strings.Contains(action, "*") || strings.Contains(action, "put") || strings.Contains(action, "attach") || strings.Contains(action, "create") || strings.Contains(action, "update") || strings.Contains(action, "delete") || action == "iam:passrole") {
		if resource == "*" {
			return graph.PrivilegeAdmin
		}
		return graph.PrivilegeWrite
	}
	if action == "iam:passrole" && resource == "*" {
		return graph.PrivilegeAdmin
	}
	if isReadAction(action) {
		return graph.PrivilegeRead
	}
	return graph.PrivilegeWrite
}

func isReadAction(action string) bool {
	for _, prefix := range []string{"get", "list", "describe", "head", "batchget"} {
		parts := strings.SplitN(action, ":", 2)
		name := action
		if len(parts) == 2 {
			name = parts[1]
		}
		if strings.HasPrefix(name, prefix) {
			return action != "*"
		}
	}
	return false
}

func maxClass(a, b graph.PrivilegeClass) graph.PrivilegeClass {
	rank := map[graph.PrivilegeClass]int{"": 0, graph.PrivilegeRead: 1, graph.PrivilegeWrite: 2, graph.PrivilegeAdmin: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}
