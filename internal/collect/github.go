package collect

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jakekiernan/actiontrust/internal/graph"
)

const maxGitHubBytes = 8 << 20

// GitHubOptions configures GitHub collection.
type GitHubOptions struct {
	Owner      string
	Repo       string
	Token      string
	BaseURL    string
	FixtureDir string
	HTTPClient *http.Client
}

// ReadGitHub loads repository, workflow, environment, protection, and OIDC
// subject settings. FixtureDir selects offline mode and ignores Token.
func ReadGitHub(opts GitHubOptions) (graph.GitHubInventory, error) {
	if opts.FixtureDir != "" {
		return loadGitHubFixtures(opts.FixtureDir)
	}
	if opts.Owner == "" || opts.Repo == "" {
		return graph.GitHubInventory{}, fmt.Errorf("github owner and repo are required")
	}
	return collectGitHubAPI(opts)
}

func loadGitHubFixtures(dir string) (graph.GitHubInventory, error) {
	var inv graph.GitHubInventory
	if err := readJSONFile(filepath.Join(dir, "repository.json"), &inv.Repository); err != nil {
		if !os.IsNotExist(err) {
			return graph.GitHubInventory{}, err
		}
		inv.Missing = append(inv.Missing, "repository identity")
	}
	var oidc struct {
		UseDefault          bool     `json:"use_default"`
		UseImmutableSubject bool     `json:"use_immutable_subject"`
		SubClaimPrefix      string   `json:"sub_claim_prefix"`
		IncludeClaimKeys    []string `json:"include_claim_keys"`
	}
	if err := readJSONFile(filepath.Join(dir, "oidc.json"), &oidc); err != nil {
		inv.Missing = append(inv.Missing, "oidc subject customization")
	} else {
		inv.Repository.UseDefaultSubject = oidc.UseDefault
		inv.Repository.UseImmutableSubject = oidc.UseImmutableSubject
		inv.Repository.SubClaimPrefix = oidc.SubClaimPrefix
		inv.Repository.IncludeClaimKeys = oidc.IncludeClaimKeys
		inv.Repository.SubjectKnown = oidc.SubClaimPrefix != ""
	}

	workflowDir := filepath.Join(dir, "workflows")
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		return graph.GitHubInventory{}, fmt.Errorf("read workflows: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		path := filepath.Join(workflowDir, name)
		data, err := readLimitedFile(path, maxWorkflowBytes)
		if err != nil {
			return graph.GitHubInventory{}, err
		}
		wf, err := parseWorkflow(".github/workflows/"+name, data)
		if err != nil {
			return graph.GitHubInventory{}, err
		}
		inv.Workflows = append(inv.Workflows, wf)
	}

	envDir := filepath.Join(dir, "environments")
	if envEntries, err := os.ReadDir(envDir); err == nil {
		for _, entry := range envEntries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			data, err := readLimitedFile(filepath.Join(envDir, entry.Name()), maxGitHubBytes)
			if err != nil {
				return graph.GitHubInventory{}, err
			}
			env, err := parseEnvironmentJSON(data)
			if err != nil {
				return graph.GitHubInventory{}, err
			}
			inv.Environments = append(inv.Environments, env)
		}
	} else {
		inv.Missing = append(inv.Missing, "environments")
	}

	if err := readJSONFile(filepath.Join(dir, "rulesets.json"), &inv.Protections); err != nil {
		inv.Missing = append(inv.Missing, "rulesets")
	}
	var classic []graph.RefProtection
	if err := readJSONFile(filepath.Join(dir, "branch-protection.json"), &classic); err != nil {
		inv.Missing = append(inv.Missing, "branch protection")
	} else {
		inv.Protections = append(inv.Protections, classic...)
	}
	return inv, nil
}

func parseEnvironmentJSON(data []byte) (graph.Environment, error) {
	var raw struct {
		Name            string `json:"name"`
		CanAdminsBypass *bool  `json:"can_admins_bypass"`
		ProtectionRules []struct {
			Type              string `json:"type"`
			PreventSelfReview bool   `json:"prevent_self_review"`
			WaitTimer         int    `json:"wait_timer"`
			Reviewers         []any  `json:"reviewers"`
		} `json:"protection_rules"`
		DeploymentBranchPolicy *struct {
			ProtectedBranches    bool `json:"protected_branches"`
			CustomBranchPolicies bool `json:"custom_branch_policies"`
		} `json:"deployment_branch_policy"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return graph.Environment{}, fmt.Errorf("decode environment: %w", err)
	}
	env := graph.Environment{Name: raw.Name, Collected: true}
	if raw.CanAdminsBypass != nil {
		env.CanAdminsBypass = *raw.CanAdminsBypass
		env.CanAdminsBypassKnown = true
	}
	for _, rule := range raw.ProtectionRules {
		switch rule.Type {
		case "required_reviewers":
			env.RequiredReviewers = len(rule.Reviewers) > 0
			env.PreventSelfReview = rule.PreventSelfReview
		case "wait_timer":
			env.WaitTimer = rule.WaitTimer
		}
	}
	if raw.DeploymentBranchPolicy != nil {
		env.DeploymentBranchPolicy = true
		env.ProtectedBranches = raw.DeploymentBranchPolicy.ProtectedBranches
		env.CustomBranchPolicies = raw.DeploymentBranchPolicy.CustomBranchPolicies
	}
	return env, nil
}

func collectGitHubAPI(opts GitHubOptions) (graph.GitHubInventory, error) {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) == 0 {
					return nil
				}
				if req.URL.Host != via[0].URL.Host {
					return fmt.Errorf("refusing redirect to %s", req.URL.Host)
				}
				return nil
			},
		}
	}
	base := opts.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	api := githubAPI{client: client, base: strings.TrimRight(base, "/"), token: opts.Token}
	repoPath := "/repos/" + url.PathEscape(opts.Owner) + "/" + url.PathEscape(opts.Repo)

	var inv graph.GitHubInventory
	var repo rawRepo
	if err := api.get(repoPath, &repo); err != nil {
		return graph.GitHubInventory{}, err
	}
	inv.Repository = graph.Repository{
		Owner:         repo.Owner.Login,
		Name:          repo.Name,
		ID:            repo.ID,
		OwnerID:       repo.Owner.ID,
		DefaultBranch: repo.DefaultBranch,
		Visibility:    repo.Visibility,
	}

	var oidc rawOIDC
	if err := api.get(repoPath+"/actions/oidc/customization/sub", &oidc); err != nil {
		inv.Missing = append(inv.Missing, "oidc subject customization")
	} else {
		inv.Repository.UseDefaultSubject = oidc.UseDefault
		inv.Repository.UseImmutableSubject = oidc.UseImmutableSubject
		inv.Repository.SubClaimPrefix = oidc.SubClaimPrefix
		inv.Repository.IncludeClaimKeys = oidc.IncludeClaimKeys
		inv.Repository.SubjectKnown = oidc.SubClaimPrefix != ""
	}

	var perms rawWorkflowPerms
	if err := api.get(repoPath+"/actions/permissions/workflow", &perms); err != nil {
		inv.Missing = append(inv.Missing, "default workflow permissions")
	} else {
		inv.Repository.DefaultWorkflowPermissions = perms.DefaultWorkflowPermissions
		inv.Repository.PermissionsKnown = perms.DefaultWorkflowPermissions != ""
	}

	var fork rawForkWorkflows
	if err := api.get(repoPath+"/actions/permissions/fork-pr-workflows-private-repos", &fork); err != nil {
		inv.Missing = append(inv.Missing, "fork pull request token policy")
	} else {
		inv.Repository.ForkWriteTokens = fork.SendWriteTokensToWorkflows
		inv.Repository.ForkWriteTokensKnown = true
	}

	workflows, err := api.listWorkflowFiles(repoPath)
	if err != nil {
		return graph.GitHubInventory{}, err
	}
	inv.Workflows = workflows

	envs, missingEnv := api.listEnvironments(repoPath)
	inv.Environments = envs
	if missingEnv {
		inv.Missing = append(inv.Missing, "environments")
	}

	protections, missingProt := api.listProtections(repoPath, inv.Repository.DefaultBranch)
	inv.Protections = protections
	if missingProt {
		inv.Missing = append(inv.Missing, "rulesets or branch protection")
	}
	return inv, nil
}

type githubAPI struct {
	client *http.Client
	base   string
	token  string
}

type rawRepo struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	Visibility    string `json:"visibility"`
	Owner         struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	} `json:"owner"`
}

type rawOIDC struct {
	UseDefault          bool     `json:"use_default"`
	UseImmutableSubject bool     `json:"use_immutable_subject"`
	SubClaimPrefix      string   `json:"sub_claim_prefix"`
	IncludeClaimKeys    []string `json:"include_claim_keys"`
}

type rawWorkflowPerms struct {
	DefaultWorkflowPermissions string `json:"default_workflow_permissions"`
}

type rawForkWorkflows struct {
	SendWriteTokensToWorkflows bool `json:"send_write_tokens_to_workflows"`
}

func (api githubAPI) get(path string, dest any) error {
	req, err := http.NewRequest(http.MethodGet, api.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if api.token != "" {
		req.Header.Set("Authorization", "Bearer "+api.token)
	}
	resp, err := api.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxGitHubBytes {
		return fmt.Errorf("github response exceeds %d bytes", maxGitHubBytes)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("github %s: %s", path, resp.Status)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("github %s: %s", path, resp.Status)
	}
	if dest == nil {
		return nil
	}
	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("decode github %s: %w", path, err)
	}
	return nil
}

func (api githubAPI) listWorkflowFiles(repoPath string) ([]graph.Workflow, error) {
	var listing []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}
	if err := api.get(repoPath+"/contents/.github/workflows", &listing); err != nil {
		return nil, err
	}
	var out []graph.Workflow
	for _, item := range listing {
		if item.Type != "file" {
			continue
		}
		if !strings.HasSuffix(item.Name, ".yml") && !strings.HasSuffix(item.Name, ".yaml") {
			continue
		}
		var file struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if err := api.get(repoPath+"/contents/"+item.Path, &file); err != nil {
			return nil, err
		}
		data, err := decodeGitHubContent(file.Content, file.Encoding)
		if err != nil {
			return nil, err
		}
		wf, err := parseWorkflow(item.Path, data)
		if err != nil {
			return nil, err
		}
		out = append(out, wf)
	}
	return out, nil
}

func (api githubAPI) listEnvironments(repoPath string) ([]graph.Environment, bool) {
	var payload struct {
		Environments []json.RawMessage `json:"environments"`
	}
	if err := api.get(repoPath+"/environments", &payload); err != nil {
		return nil, true
	}
	var out []graph.Environment
	for _, raw := range payload.Environments {
		env, err := parseEnvironmentJSON(raw)
		if err != nil {
			return out, true
		}
		out = append(out, env)
	}
	return out, false
}

func (api githubAPI) listProtections(repoPath, defaultBranch string) ([]graph.RefProtection, bool) {
	missing := false
	var out []graph.RefProtection
	var rulesets []struct {
		Name        string `json:"name"`
		Target      string `json:"target"`
		Enforcement string `json:"enforcement"`
		Conditions  struct {
			RefName struct {
				Include []string `json:"include"`
			} `json:"ref_name"`
		} `json:"conditions"`
		BypassActors []struct {
			ActorType string `json:"actor_type"`
		} `json:"bypass_actors"`
		Rules []struct {
			Type string `json:"type"`
		} `json:"rules"`
	}
	if err := api.get(repoPath+"/rulesets", &rulesets); err != nil {
		missing = true
	} else {
		for _, ruleset := range rulesets {
			if ruleset.Enforcement != "active" {
				continue
			}
			prot := graph.RefProtection{Source: "ruleset", Collected: true}
			if len(ruleset.Conditions.RefName.Include) > 0 {
				prot.Pattern = ruleset.Conditions.RefName.Include[0]
			}
			for _, actor := range ruleset.BypassActors {
				prot.BypassActors = append(prot.BypassActors, actor.ActorType)
			}
			for _, rule := range ruleset.Rules {
				if rule.Type == "pull_request" {
					prot.RequiredReviews = true
				}
				if rule.Type == "update" || rule.Type == "non_fast_forward" {
					prot.RestrictPushes = true
				}
			}
			out = append(out, prot)
		}
	}
	if defaultBranch != "" {
		var classic struct {
			RequiredPullRequestReviews *struct {
				RequiredApprovingReviewCount int `json:"required_approving_review_count"`
			} `json:"required_pull_request_reviews"`
			Restrictions *struct{} `json:"restrictions"`
		}
		if err := api.get(repoPath+"/branches/"+url.PathEscape(defaultBranch)+"/protection", &classic); err != nil {
			missing = true
		} else {
			prot := graph.RefProtection{
				Pattern:   defaultBranch,
				Source:    "branch",
				Collected: true,
			}
			if classic.RequiredPullRequestReviews != nil {
				prot.RequiredReviews = classic.RequiredPullRequestReviews.RequiredApprovingReviewCount > 0
			}
			prot.RestrictPushes = classic.Restrictions != nil
			out = append(out, prot)
		}
	}
	return out, missing
}

func decodeGitHubContent(content, encoding string) ([]byte, error) {
	if encoding != "" && encoding != "base64" {
		return nil, fmt.Errorf("unsupported github content encoding %s", encoding)
	}
	cleaned := strings.ReplaceAll(content, "\n", "")
	data, err := decodeBase64(cleaned)
	if err != nil {
		return nil, err
	}
	if len(data) > maxWorkflowBytes {
		return nil, fmt.Errorf("workflow exceeds %d bytes", maxWorkflowBytes)
	}
	return data, nil
}

func readJSONFile(path string, dest any) error {
	data, err := readLimitedFile(path, maxGitHubBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func readLimitedFile(path string, limit int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}
