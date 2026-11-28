package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iampath/iampath/pkg/models"
)

// StatementMatch records one policy statement that matched an evaluated action and resource.
type StatementMatch struct {
	PolicyName string
	PolicyARN  string
	Sid        string
	Effect     string
	Actions    []string
	Resources  []string
	Conditions []string
}

// RoleAccessResult captures the role-level authorization outcome for an action on a resource.
type RoleAccessResult struct {
	Allowed         bool
	Status          models.AccessStatus
	AllowingMatches []StatementMatch
	DenyingMatches  []StatementMatch
	Conditions      []string
	Limitations     []string
}

// RoleResourceGrant aggregates effective permissions from an IAMRole to a discovered AWSResource or wildcard target.
type RoleResourceGrant struct {
	RoleARN     string
	ResourceARN string // Resource ARN or "*" for wildcard targets
	IsWildcard  bool
	Status      models.AccessStatus
	Actions     []string
	Conditions  []string
	Policies    []string // Policy names or ARNs contributing to the grant
	Evidence    []models.Evidence
	Limitations []string
}

// IndexPolicies builds an ARN -> IAMPolicy lookup map.
func IndexPolicies(policies []models.IAMPolicy) map[string]models.IAMPolicy {
	idx := make(map[string]models.IAMPolicy, len(policies))
	for _, p := range policies {
		if p.ARN != "" {
			idx[p.ARN] = p
		}
	}
	return idx
}

// CollectRolePolicies resolves all inline and attached managed policies for a role,
// plus any missing policy ARNs that could not be resolved.
func CollectRolePolicies(role models.IAMRole, policyIndex map[string]models.IAMPolicy) ([]models.IAMPolicy, []string) {
	resolved := make([]models.IAMPolicy, 0, len(role.InlinePolicies)+len(role.AttachedPolicyARNs))
	resolved = append(resolved, role.InlinePolicies...)

	var missing []string
	for _, arn := range role.AttachedPolicyARNs {
		if p, ok := policyIndex[arn]; ok {
			resolved = append(resolved, p)
		} else {
			missing = append(missing, arn)
		}
	}
	sort.Strings(missing)
	return resolved, missing
}

// EvaluateRoleAction evaluates whether role is allowed to perform action on resourceARN,
// accounting for Explicit Deny across all role policies, PermissionsBoundary intersection, and Conditions.
func EvaluateRoleAction(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	action string,
	resource *models.AWSResource,
) RoleAccessResult {
	resourceARN := "*"
	if resource != nil && resource.ARN != "" {
		resourceARN = resource.ARN
	}

	policies, missing := CollectRolePolicies(role, policyIndex)
	identityEval := evalPolicySet(policies, action, resourceARN)

	var res RoleAccessResult
	for _, m := range missing {
		res.Limitations = append(res.Limitations, fmt.Sprintf("managed policy %s was not present in snapshot", m))
	}

	// Unconditional Explicit Deny in identity policies always blocks.
	if identityEval.hasUnconditionalDeny {
		res.Allowed = false
		res.Status = models.AccessBlockedByDeny
		res.DenyingMatches = identityEval.denies
		return res
	}

	// Check optional resource-based policy explicit deny.
	if resource != nil && resource.ResourcePolicy != nil {
		rpEval := evalPolicySet([]models.IAMPolicy{{
			Name:     resource.Name + "-resource-policy",
			Document: *resource.ResourcePolicy,
		}}, action, resourceARN)
		if rpEval.hasUnconditionalDeny && resourcePolicyAppliesToRole(rpEval.denies, *resource.ResourcePolicy, role.ARN) {
			res.Allowed = false
			res.Status = models.AccessBlockedByDeny
			res.DenyingMatches = rpEval.denies
			return res
		}
		if len(rpEval.denies) > 0 {
			res.Limitations = append(res.Limitations, fmt.Sprintf("resource policy on %s contains conditional Deny statements", resourceARN))
		}
	}

	// Check PermissionsBoundary intersection if present on the role.
	var boundaryEval setEvalResult
	hasBoundary := role.PermissionsBoundaryARN != ""
	if hasBoundary {
		if bp, ok := policyIndex[role.PermissionsBoundaryARN]; ok {
			boundaryEval = evalPolicySet([]models.IAMPolicy{bp}, action, resourceARN)
			if boundaryEval.hasUnconditionalDeny {
				res.Allowed = false
				res.Status = models.AccessBlockedByDeny
				res.DenyingMatches = boundaryEval.denies
				return res
			}
		} else {
			res.Limitations = append(res.Limitations, fmt.Sprintf("permissions boundary %s was not present in snapshot", role.PermissionsBoundaryARN))
		}
	}

	if len(identityEval.allows) == 0 {
		return res
	}
	if hasBoundary {
		if _, ok := policyIndex[role.PermissionsBoundaryARN]; ok && len(boundaryEval.allows) == 0 {
			// Boundary did not allow the action; effective permission is denied implicitly.
			return res
		}
	}

	res.Allowed = true
	res.AllowingMatches = identityEval.allows

	var conds []string
	allAllowsConditional := true
	for _, m := range identityEval.allows {
		if len(m.Conditions) == 0 {
			allAllowsConditional = false
		} else {
			conds = append(conds, m.Conditions...)
		}
	}
	if hasBoundary {
		for _, m := range boundaryEval.allows {
			if len(m.Conditions) > 0 {
				conds = append(conds, m.Conditions...)
			}
		}
	}

	res.Conditions = uniqueSorted(conds)

	switch {
	case len(identityEval.conditionalDenies) > 0 || len(boundaryEval.conditionalDenies) > 0 || len(res.Limitations) > 0:
		res.Status = models.AccessUncertain
		res.DenyingMatches = append(res.DenyingMatches, identityEval.conditionalDenies...)
		res.DenyingMatches = append(res.DenyingMatches, boundaryEval.conditionalDenies...)
		if len(identityEval.conditionalDenies) > 0 || len(boundaryEval.conditionalDenies) > 0 {
			res.Limitations = append(res.Limitations, "matching Deny statement has Condition keys that require runtime context")
		}
	case allAllowsConditional || (hasBoundary && len(boundaryEval.allows) > 0 && allMatchesConditional(boundaryEval.allows)):
		res.Status = models.AccessConditionConstrained
	default:
		res.Status = models.AccessEffectivePotential
	}

	return res
}

// DiscoverRoleResourceGrants finds effective grants from an IAMRole to known AWS resources
// plus any wildcard ("*") resource statements.
func DiscoverRoleResourceGrants(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	resources []models.AWSResource,
) []RoleResourceGrant {
	policies, _ := CollectRolePolicies(role, policyIndex)
	candidateActions := extractCandidateActions(policies)
	if len(candidateActions) == 0 {
		return nil
	}

	var grants []RoleResourceGrant

	// Evaluate against each concrete discovered AWS resource.
	for i := range resources {
		res := resources[i]
		if grant, ok := evaluateRoleAgainstResource(role, policyIndex, candidateActions, &res); ok {
			grants = append(grants, grant)
		}
	}

	// Also detect statements granting wildcard Resource: "*" (or NotResource) regardless of concrete inventory.
	if wildcardGrant, ok := evaluateRoleWildcardGrant(role, policyIndex, policies); ok {
		grants = append(grants, wildcardGrant)
	}

	sort.Slice(grants, func(i, j int) bool {
		return grants[i].ResourceARN < grants[j].ResourceARN
	})
	return grants
}

func evaluateRoleAgainstResource(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	candidateActions []string,
	res *models.AWSResource,
) (RoleResourceGrant, bool) {
	servicePrefix := resourceServicePrefix(res.Type)
	var matchedActions []string
	var conditions []string
	var limitations []string
	var evidence []models.Evidence
	policyNames := make(map[string]struct{})
	var statuses []models.AccessStatus

	for _, act := range candidateActions {
		if !actionRelevantToService(act, servicePrefix) {
			continue
		}
		eval := EvaluateRoleAction(role, policyIndex, act, res)
		if !eval.Allowed {
			continue
		}
		matchedActions = append(matchedActions, act)
		statuses = append(statuses, eval.Status)
		conditions = append(conditions, eval.Conditions...)
		limitations = append(limitations, eval.Limitations...)
		for _, m := range eval.AllowingMatches {
			pLabel := m.PolicyName
			if m.PolicyARN != "" {
				pLabel = m.PolicyARN
			}
			policyNames[pLabel] = struct{}{}
			evidence = append(evidence, models.Evidence{
				Source:  "IAMPolicy Statement",
				Subject: pLabel,
				Detail:  fmt.Sprintf("Allow %s on %s", strings.Join(m.Actions, ","), strings.Join(m.Resources, ",")),
			})
		}
	}

	if len(matchedActions) == 0 {
		return RoleResourceGrant{}, false
	}

	return RoleResourceGrant{
		RoleARN:     role.ARN,
		ResourceARN: res.ARN,
		IsWildcard:  false,
		Status:      combineStatuses(statuses),
		Actions:     uniqueSorted(matchedActions),
		Conditions:  uniqueSorted(conditions),
		Policies:    mapKeysSorted(policyNames),
		Evidence:    dedupEvidence(evidence),
		Limitations: uniqueSorted(limitations),
	}, true
}

func evaluateRoleWildcardGrant(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	policies []models.IAMPolicy,
) (RoleResourceGrant, bool) {
	var wildcardActions []string
	for _, p := range policies {
		for _, stmt := range p.Document.Statements {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			if hasWildcardResource(stmt) {
				wildcardActions = append(wildcardActions, stmt.Actions...)
			}
		}
	}
	wildcardActions = uniqueSorted(wildcardActions)
	if len(wildcardActions) == 0 {
		return RoleResourceGrant{}, false
	}

	var matched []string
	var statuses []models.AccessStatus
	var conditions []string
	var limitations []string
	var evidence []models.Evidence
	policyNames := make(map[string]struct{})

	for _, act := range wildcardActions {
		eval := EvaluateRoleAction(role, policyIndex, act, nil)
		if !eval.Allowed {
			continue
		}
		matched = append(matched, act)
		statuses = append(statuses, eval.Status)
		conditions = append(conditions, eval.Conditions...)
		limitations = append(limitations, eval.Limitations...)
		for _, m := range eval.AllowingMatches {
			pLabel := m.PolicyName
			if m.PolicyARN != "" {
				pLabel = m.PolicyARN
			}
			policyNames[pLabel] = struct{}{}
			evidence = append(evidence, models.Evidence{
				Source:  "IAMPolicy Wildcard Statement",
				Subject: pLabel,
				Detail:  fmt.Sprintf("Allow %s on Resource *", strings.Join(m.Actions, ",")),
			})
		}
	}

	if len(matched) == 0 {
		return RoleResourceGrant{}, false
	}

	return RoleResourceGrant{
		RoleARN:     role.ARN,
		ResourceARN: "*",
		IsWildcard:  true,
		Status:      combineStatuses(statuses),
		Actions:     uniqueSorted(matched),
		Conditions:  uniqueSorted(conditions),
		Policies:    mapKeysSorted(policyNames),
		Evidence:    dedupEvidence(evidence),
		Limitations: uniqueSorted(limitations),
	}, true
}

type setEvalResult struct {
	allows               []StatementMatch
	denies               []StatementMatch
	conditionalDenies    []StatementMatch
	hasUnconditionalDeny bool
}

func evalPolicySet(policies []models.IAMPolicy, action, resourceARN string) setEvalResult {
	var out setEvalResult
	for _, p := range policies {
		for _, stmt := range p.Document.Statements {
			if !MatchesStatementAction(stmt.Actions, stmt.NotActions, action) {
				continue
			}
			if !MatchesStatementResource(stmt.Resources, stmt.NotResources, resourceARN) {
				continue
			}
			conds := FormatConditions(stmt.Conditions)
			match := StatementMatch{
				PolicyName: p.Name,
				PolicyARN:  p.ARN,
				Sid:        stmt.Sid,
				Effect:     stmt.Effect,
				Actions:    stmt.Actions,
				Resources:  stmt.Resources,
				Conditions: conds,
			}
			if strings.EqualFold(stmt.Effect, "Deny") {
				out.denies = append(out.denies, match)
				if len(conds) == 0 {
					out.hasUnconditionalDeny = true
				} else {
					out.conditionalDenies = append(out.conditionalDenies, match)
				}
			} else if strings.EqualFold(stmt.Effect, "Allow") {
				out.allows = append(out.allows, match)
			}
		}
	}
	return out
}

func resourcePolicyAppliesToRole(_ []StatementMatch, doc models.PolicyDocument, roleARN string) bool {
	for _, stmt := range doc.Statements {
		if !strings.EqualFold(stmt.Effect, "Deny") {
			continue
		}
		if len(stmt.Principals) == 0 {
			return true
		}
		if vals, ok := stmt.Principals["*"]; ok && MatchAny(vals, "*", true) {
			return true
		}
		if vals, ok := stmt.Principals["AWS"]; ok {
			if MatchAny(vals, "*", true) || MatchAny(vals, roleARN, true) {
				return true
			}
		}
	}
	return false
}

func extractCandidateActions(policies []models.IAMPolicy) []string {
	seen := make(map[string]struct{})
	for _, p := range policies {
		for _, stmt := range p.Document.Statements {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			for _, act := range stmt.Actions {
				seen[act] = struct{}{}
			}
		}
	}
	return mapKeysSorted(seen)
}

func hasWildcardResource(stmt models.Statement) bool {
	for _, r := range stmt.Resources {
		if strings.TrimSpace(r) == "*" {
			return true
		}
	}
	return len(stmt.NotResources) > 0
}

func resourceServicePrefix(t models.AWSResourceType) string {
	switch t {
	case models.ResourceS3Bucket:
		return "s3"
	case models.ResourceSecretsManagerSecret:
		return "secretsmanager"
	case models.ResourceKMSKey:
		return "kms"
	case models.ResourceRDSInstance:
		return "rds"
	default:
		return ""
	}
}

func actionRelevantToService(action, svc string) bool {
	if action == "*" || strings.HasPrefix(action, "*:") {
		return true
	}
	parts := strings.SplitN(strings.ToLower(action), ":", 2)
	if len(parts) == 0 {
		return false
	}
	return MatchWildcard(parts[0], svc, false)
}

func allMatchesConditional(matches []StatementMatch) bool {
	for _, m := range matches {
		if len(m.Conditions) == 0 {
			return false
		}
	}
	return len(matches) > 0
}

func combineStatuses(statuses []models.AccessStatus) models.AccessStatus {
	hasEffective := false
	hasConstrained := false
	hasUncertain := false
	for _, s := range statuses {
		switch s {
		case models.AccessEffectivePotential:
			hasEffective = true
		case models.AccessConditionConstrained:
			hasConstrained = true
		case models.AccessUncertain:
			hasUncertain = true
		}
	}
	switch {
	case hasEffective:
		return models.AccessEffectivePotential
	case hasConstrained:
		return models.AccessConditionConstrained
	case hasUncertain:
		return models.AccessUncertain
	default:
		return models.AccessUncertain
	}
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	return mapKeysSorted(seen)
}

func mapKeysSorted(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupEvidence(in []models.Evidence) []models.Evidence {
	seen := make(map[string]struct{}, len(in))
	out := make([]models.Evidence, 0, len(in))
	for _, ev := range in {
		key := ev.Source + "|" + ev.Subject + "|" + ev.Detail
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ev)
	}
	return out
}
