package graph

// GCPInventory is the GCP Workload Identity Federation portion of a snapshot.
type GCPInventory struct {
	Pools     []WIPPool     `json:"pools,omitempty"`
	Providers []WIPProvider `json:"providers,omitempty"`
	Bindings  []SABinding   `json:"bindings,omitempty"`
}

// WIPPool is a workload identity pool.
type WIPPool struct {
	Address string      `json:"address"`
	ID      StringField `json:"id"`
}

// WIPProvider is a pool provider, usually GitHub OIDC.
type WIPProvider struct {
	Address            string      `json:"address"`
	ID                 StringField `json:"id"`
	PoolID             StringField `json:"pool_id"`
	Issuer             StringField `json:"issuer"`
	AttributeCondition StringField `json:"attribute_condition"`
}

// SABinding grants a principal set permission to impersonate a service account.
type SABinding struct {
	Address        string   `json:"address"`
	ServiceAccount string   `json:"service_account"`
	Role           string   `json:"role"`
	Members        []string `json:"members"`
}
