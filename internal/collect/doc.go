// Package collect reads Terraform, and later AWS and GitHub, into snapshots
// for OIDC trust correlation. Collectors do not match claims or emit findings.
// Missing or computed inputs stay unknown.
package collect

import "github.com/jakekiernan/actiontrust/internal/graph"

// Snapshot is the collected inventory. GitHub fields stay empty until that
// collector lands.
type Snapshot struct {
	AWS graph.Inventory `json:"aws"`
}
