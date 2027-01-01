package graph

// StringField is a collected string that may be unknown.
// Unknown values must not be replaced with guesses.
type StringField struct {
	Value   string `json:"value,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Known reports whether the field has a usable value.
func (f StringField) Known() bool {
	return !f.Unknown
}

// StringListField is a collected string list that may be unknown.
type StringListField struct {
	Values  []string `json:"values,omitempty"`
	Unknown bool     `json:"unknown,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

// Principal is a normalized IAM principal block.
type Principal struct {
	Wildcard  bool     `json:"wildcard,omitempty"`
	Federated []string `json:"federated,omitempty"`
	AWS       []string `json:"aws,omitempty"`
	Service   []string `json:"service,omitempty"`
}

// Condition is one IAM condition key under one operator.
type Condition struct {
	Operator string   `json:"operator"`
	Key      string   `json:"key"`
	Values   []string `json:"values"`
}

// TrustStatement is one statement from a role trust policy.
type TrustStatement struct {
	Sid           string      `json:"sid,omitempty"`
	Effect        string      `json:"effect"`
	Principals    Principal   `json:"principals"`
	NotPrincipals Principal   `json:"not_principals"`
	Actions       []string    `json:"actions,omitempty"`
	NotActions    []string    `json:"not_actions,omitempty"`
	Conditions    []Condition `json:"conditions,omitempty"`
}

// TrustPolicy is a role assume-role policy.
type TrustPolicy struct {
	Unknown    bool             `json:"unknown,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	Statements []TrustStatement `json:"statements,omitempty"`
}

// PermissionStatement is one statement from an identity policy.
type PermissionStatement struct {
	Sid          string   `json:"sid,omitempty"`
	Effect       string   `json:"effect"`
	Actions      []string `json:"actions,omitempty"`
	NotActions   []string `json:"not_actions,omitempty"`
	Resources    []string `json:"resources,omitempty"`
	NotResources []string `json:"not_resources,omitempty"`
}

// PrivilegeClass is the coarse permission rank used when a full policy
// document is unavailable. Empty means the class was not assigned.
type PrivilegeClass string

const (
	// PrivilegeAdmin can rewrite IAM or grant unrestricted access.
	PrivilegeAdmin PrivilegeClass = "admin"
	// PrivilegeWrite can mutate data or infrastructure without the admin cases.
	PrivilegeWrite PrivilegeClass = "write"
	// PrivilegeRead is limited to read APIs.
	PrivilegeRead PrivilegeClass = "read"
)

// PolicyDocument is a normalized IAM identity policy.
// PrivilegeClass may be set for a well-known AWS managed policy even when
// Statements are absent. Ranking can use that class offline. Unknown still
// means the full document was not collected.
type PolicyDocument struct {
	Unknown        bool                  `json:"unknown,omitempty"`
	Reason         string                `json:"reason,omitempty"`
	PrivilegeClass PrivilegeClass        `json:"privilege_class,omitempty"`
	Statements     []PermissionStatement `json:"statements,omitempty"`
}

// ManagedPolicy is a managed policy attached to a role.
type ManagedPolicy struct {
	ARN      StringField    `json:"arn"`
	Name     StringField    `json:"name"`
	Document PolicyDocument `json:"document"`
	Source   string         `json:"source"`
}

// InlinePolicy is an inline role policy.
type InlinePolicy struct {
	Name     StringField    `json:"name"`
	Document PolicyDocument `json:"document"`
	Source   string         `json:"source"`
}

// PermissionSet is the permission material collected for one role.
type PermissionSet struct {
	Unknown  bool            `json:"unknown,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Boundary StringField     `json:"boundary"`
	Managed  []ManagedPolicy `json:"managed,omitempty"`
	Inline   []InlinePolicy  `json:"inline,omitempty"`
}

// CloudRole is one IAM role extracted from Terraform or, later, live AWS.
type CloudRole struct {
	Address     string        `json:"address"`
	Name        StringField   `json:"name"`
	ARN         StringField   `json:"arn"`
	Trust       TrustPolicy   `json:"trust"`
	Permissions PermissionSet `json:"permissions"`
}

// OIDCProvider is one IAM OIDC provider.
type OIDCProvider struct {
	Address   string          `json:"address"`
	ARN       StringField     `json:"arn"`
	URL       StringField     `json:"url"`
	ClientIDs StringListField `json:"client_ids"`
}

// Inventory is the AWS portion of a collected snapshot.
type Inventory struct {
	Roles     []CloudRole    `json:"roles"`
	Providers []OIDCProvider `json:"providers"`
}
