// Package collect reads Terraform, GitHub, and later live AWS into snapshots
// for OIDC trust correlation. Collectors do not match claims or emit findings.
// Missing or computed inputs stay unknown.
package collect

import "github.com/jakekiernan/actiontrust/internal/graph"

// Snapshot is the collected inventory.
type Snapshot struct {
	AWS    graph.Inventory       `json:"aws"`
	GCP    graph.GCPInventory    `json:"gcp"`
	GitHub graph.GitHubInventory `json:"github"`
}
