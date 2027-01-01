package graph

// Repository is the GitHub repository under scan.
type Repository struct {
	Owner                      string   `json:"owner"`
	Name                       string   `json:"name"`
	ID                         int64    `json:"id"`
	OwnerID                    int64    `json:"owner_id"`
	DefaultBranch              string   `json:"default_branch"`
	Visibility                 string   `json:"visibility,omitempty"`
	SubClaimPrefix             string   `json:"sub_claim_prefix,omitempty"`
	UseImmutableSubject        bool     `json:"use_immutable_subject"`
	UseDefaultSubject          bool     `json:"use_default_subject"`
	IncludeClaimKeys           []string `json:"include_claim_keys,omitempty"`
	SubjectKnown               bool     `json:"subject_known"`
	DefaultWorkflowPermissions string   `json:"default_workflow_permissions,omitempty"`
	PermissionsKnown           bool     `json:"permissions_known"`
	ForkWriteTokens            bool     `json:"fork_write_tokens"`
	ForkWriteTokensKnown       bool     `json:"fork_write_tokens_known"`
}

// FullName returns owner/name.
func (r Repository) FullName() string {
	if r.Owner == "" || r.Name == "" {
		return ""
	}
	return r.Owner + "/" + r.Name
}

// Permissions is an Actions permissions block. Empty map with Set means
// every omitted scope is none.
type Permissions struct {
	Set     bool              `json:"set"`
	All     string            `json:"all,omitempty"`
	Scopes  map[string]string `json:"scopes,omitempty"`
	Unknown bool              `json:"unknown,omitempty"`
	Reason  string            `json:"reason,omitempty"`
}

// Trigger is one workflow event and its filters.
type Trigger struct {
	Event          string   `json:"event"`
	Branches       []string `json:"branches,omitempty"`
	BranchesIgnore []string `json:"branches_ignore,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	TagsIgnore     []string `json:"tags_ignore,omitempty"`
	Workflows      []string `json:"workflows,omitempty"`
	Types          []string `json:"types,omitempty"`
}

// Job is one workflow job after permission and environment parsing.
type Job struct {
	ID                 string      `json:"id"`
	Permissions        Permissions `json:"permissions"`
	Environment        string      `json:"environment,omitempty"`
	EnvironmentUnknown bool        `json:"environment_unknown,omitempty"`
	If                 string      `json:"if,omitempty"`
	Uses               string      `json:"uses,omitempty"`
	Needs              []string    `json:"needs,omitempty"`
	Audience           string      `json:"audience,omitempty"`
	AudienceKnown      bool        `json:"audience_known"`
	RoleARN            string      `json:"role_arn,omitempty"`
	ChecksOutUntrusted bool        `json:"checks_out_untrusted,omitempty"`
}

// Workflow is one parsed workflow file.
type Workflow struct {
	Path        string      `json:"path"`
	Name        string      `json:"name,omitempty"`
	Triggers    []Trigger   `json:"triggers"`
	Permissions Permissions `json:"permissions"`
	Jobs        []Job       `json:"jobs"`
}

// Environment is one GitHub environment and its protection rules.
type Environment struct {
	Name                   string `json:"name"`
	Collected              bool   `json:"collected"`
	RequiredReviewers      bool   `json:"required_reviewers"`
	PreventSelfReview      bool   `json:"prevent_self_review"`
	WaitTimer              int    `json:"wait_timer,omitempty"`
	CanAdminsBypass        bool   `json:"can_admins_bypass"`
	CanAdminsBypassKnown   bool   `json:"can_admins_bypass_known"`
	DeploymentBranchPolicy bool   `json:"deployment_branch_policy"`
	ProtectedBranches      bool   `json:"protected_branches"`
	CustomBranchPolicies   bool   `json:"custom_branch_policies"`
	AutoCreated            bool   `json:"auto_created,omitempty"`
}

// RefProtection is a ruleset or classic branch protection covering a ref.
type RefProtection struct {
	Pattern         string   `json:"pattern"`
	Source          string   `json:"source"`
	RequiredReviews bool     `json:"required_reviews"`
	RestrictPushes  bool     `json:"restrict_pushes"`
	BypassActors    []string `json:"bypass_actors,omitempty"`
	Collected       bool     `json:"collected"`
}

// GitHubInventory is the GitHub portion of a collected snapshot.
type GitHubInventory struct {
	Repository   Repository      `json:"repository"`
	Workflows    []Workflow      `json:"workflows"`
	Environments []Environment   `json:"environments"`
	Protections  []RefProtection `json:"protections"`
	Missing      []string        `json:"missing,omitempty"`
}

// ClaimSet is one predicted OIDC token a job can mint.
type ClaimSet struct {
	WorkflowPath        string        `json:"workflow_path"`
	WorkflowName        string        `json:"workflow_name,omitempty"`
	JobID               string        `json:"job_id"`
	Event               string        `json:"event"`
	Sub                 string        `json:"sub,omitempty"`
	SubUnknown          bool          `json:"sub_unknown,omitempty"`
	SubReason           string        `json:"sub_reason,omitempty"`
	Aud                 string        `json:"aud,omitempty"`
	AudUnknown          bool          `json:"aud_unknown,omitempty"`
	AudReason           string        `json:"aud_reason,omitempty"`
	Environment         string        `json:"environment,omitempty"`
	Ref                 string        `json:"ref,omitempty"`
	Repository          string        `json:"repository,omitempty"`
	RepositoryID        string        `json:"repository_id,omitempty"`
	RepositoryOwnerID   string        `json:"repository_owner_id,omitempty"`
	JobWorkflowRef      string        `json:"job_workflow_ref,omitempty"`
	Format              SubjectFormat `json:"format,omitempty"`
	UntrustedTrigger    bool          `json:"untrusted_trigger,omitempty"`
	ChecksOutUntrusted  bool          `json:"checks_out_untrusted,omitempty"`
	ReachabilityUnknown bool          `json:"reachability_unknown,omitempty"`
	ReachabilityReason  string        `json:"reachability_reason,omitempty"`
}

// RoleMatch is one claim set evaluated against one role trust policy.
type RoleMatch struct {
	RoleARN string      `json:"role_arn"`
	Claim   ClaimSet    `json:"claim"`
	Result  MatchResult `json:"result"`
	Reason  string      `json:"reason,omitempty"`
}
