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
	// FromResourcePolicy is true when the statement comes from the resource's own policy.
	FromResourcePolicy bool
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

// EvaluateRoleAction evaluates whether role is allowed to perform action on resource, following AWS
// policy evaluation logic: explicit Deny in identity, boundary, or resource policies always wins; within
// the account, either an identity-policy Allow or a resource-policy Allow naming the role grants access,
// both capped by a permissions boundary; across accounts both are required. KMS key policies must also
// delegate to the account before identity policies take effect.
func EvaluateRoleAction(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	action string,
	resource *models.AWSResource,
) RoleAccessResult {
	return evaluateRole(role, policyIndex, action, resource, false)
}

// EvaluateIdentityAction evaluates only the role's identity policies and permissions boundary for
// action on resourceARN ("" means "*"). Use it when the target's own policy is evaluated separately,
// such as a role trust policy, or for services like IAM that have no resource policies.
func EvaluateIdentityAction(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	action string,
	resourceARN string,
) RoleAccessResult {
	var res *models.AWSResource
	if resourceARN != "" {
		res = &models.AWSResource{ARN: resourceARN}
	}
	return evaluateRole(role, policyIndex, action, res, true)
}

func evaluateRole(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	action string,
	resource *models.AWSResource,
	identityOnly bool,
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
		res.Status = models.AccessBlockedByDeny
		res.DenyingMatches = identityEval.denies
		return res
	}

	var rpEval resourcePolicyEval
	hasResourcePolicy := resource != nil && resource.ResourcePolicy != nil
	if hasResourcePolicy {
		rpEval = evalResourcePolicy(*resource.ResourcePolicy, resource.Name+" resource policy", action, resourceARN, role.ARN)
		if rpEval.hasUnconditionalDeny {
			res.Status = models.AccessBlockedByDeny
			res.DenyingMatches = rpEval.denies
			return res
		}
		if len(rpEval.denies) > 0 {
			res.Limitations = append(res.Limitations, fmt.Sprintf("resource policy on %s contains conditional Deny statements", resourceARN))
		}
	}

	// A permissions boundary caps both identity-policy and role-ARN resource-policy grants.
	var boundaryEval setEvalResult
	hasBoundary := role.PermissionsBoundaryARN != ""
	boundaryKnown := false
	if hasBoundary {
		if bp, ok := policyIndex[role.PermissionsBoundaryARN]; ok {
			boundaryKnown = true
			boundaryEval = evalPolicySet([]models.IAMPolicy{bp}, action, resourceARN)
			if boundaryEval.hasUnconditionalDeny {
				res.Status = models.AccessBlockedByDeny
				res.DenyingMatches = boundaryEval.denies
				return res
			}
		} else {
			res.Limitations = append(res.Limitations, fmt.Sprintf("permissions boundary %s was not present in snapshot", role.PermissionsBoundaryARN))
		}
	}
	boundaryAllows := !boundaryKnown || len(boundaryEval.allows) > 0
	boundaryUnconditional := !boundaryKnown || hasUnconditional(boundaryEval.allows)

	identityOK := len(identityEval.allows) > 0 && boundaryAllows
	isKMSKey := !identityOnly && resource != nil && resource.Type == models.ResourceKMSKey
	if isKMSKey && identityOK {
		if !hasResourcePolicy {
			res.Limitations = append(res.Limitations, fmt.Sprintf("key policy for %s was not collected; assuming it delegates access to IAM policies", resourceARN))
		} else if len(rpEval.accountAllows) == 0 {
			// The key policy never delegates to the account, so IAM policies grant nothing on this key.
			identityOK = false
		}
	}
	resourceOK := len(rpEval.directAllows) > 0 && boundaryAllows

	roleAcct := ARNAccount(role.ARN)
	resourceAcct := ARNAccount(resourceARN)
	sameAccount := identityOnly || resourceAcct == "" || roleAcct == "" || resourceAcct == roleAcct

	var allowing []StatementMatch
	var unconditional bool
	switch {
	case sameAccount:
		if identityOK {
			allowing = append(allowing, identityEval.allows...)
			unconditional = unconditional || hasUnconditional(identityEval.allows)
		}
		if resourceOK {
			allowing = append(allowing, rpEval.directAllows...)
			unconditional = unconditional || hasUnconditional(rpEval.directAllows)
		}
	default:
		// Cross-account access needs the identity policy and the resource policy to both allow it.
		rpAllows := append(append([]StatementMatch(nil), rpEval.directAllows...), rpEval.accountAllows...)
		if identityOK && len(rpAllows) > 0 {
			allowing = append(append(allowing, identityEval.allows...), rpAllows...)
			unconditional = hasUnconditional(identityEval.allows) && hasUnconditional(rpAllows)
		}
	}
	if len(allowing) == 0 {
		return res
	}
	unconditional = unconditional && boundaryUnconditional

	res.Allowed = true
	res.AllowingMatches = allowing

	var conds []string
	for _, m := range allowing {
		conds = append(conds, m.Conditions...)
	}
	for _, m := range boundaryEval.allows {
		conds = append(conds, m.Conditions...)
	}
	res.Conditions = uniqueSorted(conds)

	conditionalDenies := len(identityEval.conditionalDenies) > 0 || len(boundaryEval.conditionalDenies) > 0
	switch {
	case conditionalDenies || len(res.Limitations) > 0:
		res.Status = models.AccessUncertain
		res.DenyingMatches = append(res.DenyingMatches, identityEval.conditionalDenies...)
		res.DenyingMatches = append(res.DenyingMatches, boundaryEval.conditionalDenies...)
		if conditionalDenies {
			res.Limitations = append(res.Limitations, "matching Deny statement has Condition keys that require runtime context")
		}
	case !unconditional:
		res.Status = models.AccessConditionConstrained
	default:
		res.Status = models.AccessEffectivePotential
	}

	return res
}

// resourcePolicyEval summarizes resource-policy statements that apply to one role principal.
type resourcePolicyEval struct {
	directAllows         []StatementMatch // Allow naming the role ARN or "*"
	accountAllows        []StatementMatch // Allow naming the role's account, which delegates to IAM policies
	denies               []StatementMatch
	hasUnconditionalDeny bool
}

func evalResourcePolicy(doc models.PolicyDocument, name, action, resourceARN, roleARN string) resourcePolicyEval {
	var out resourcePolicyEval
	for _, stmt := range doc.Statements {
		if !MatchesStatementAction(stmt.Actions, stmt.NotActions, action) ||
			!MatchesStatementResource(stmt.Resources, stmt.NotResources, resourceARN) {
			continue
		}
		if strings.EqualFold(stmt.Effect, "Deny") && onlyDeniesInsecureTransport(stmt.Conditions) {
			continue
		}
		scope := principalScope(stmt.Principals, roleARN)
		conds := FormatConditions(stmt.Conditions)
		match := StatementMatch{
			PolicyName:         name,
			Sid:                stmt.Sid,
			Effect:             stmt.Effect,
			Actions:            stmt.Actions,
			Resources:          stmt.Resources,
			Conditions:         conds,
			FromResourcePolicy: true,
		}
		switch {
		case strings.EqualFold(stmt.Effect, "Deny"):
			// A Deny without a Principal, or naming the role or its account, applies to the role.
			if scope == scopeNone && len(stmt.Principals) > 0 {
				continue
			}
			out.denies = append(out.denies, match)
			if len(conds) == 0 {
				out.hasUnconditionalDeny = true
			}
		case strings.EqualFold(stmt.Effect, "Allow") && scope == scopeDirect:
			out.directAllows = append(out.directAllows, match)
		case strings.EqualFold(stmt.Effect, "Allow") && scope == scopeAccount:
			out.accountAllows = append(out.accountAllows, match)
		}
	}
	return out
}

type principalMatch int

const (
	scopeNone principalMatch = iota
	scopeDirect
	scopeAccount
)

// principalScope reports whether a Principal element names roleARN directly (or "*"), names the
// role's account (root ARN or bare account ID), or does not apply to the role at all.
func principalScope(p models.PrincipalMap, roleARN string) principalMatch {
	if vals, ok := p["*"]; ok && MatchAny(vals, "*", true) {
		return scopeDirect
	}
	acct := ARNAccount(roleARN)
	scope := scopeNone
	for _, v := range p["AWS"] {
		v = strings.TrimSpace(v)
		switch {
		case v == "*" || v == roleARN:
			return scopeDirect
		case acct != "" && (v == acct || strings.HasSuffix(v, ":iam::"+acct+":root")):
			scope = scopeAccount
		}
	}
	return scope
}

// ARNAccount returns the account ID field of an ARN, or "" when the ARN has none (such as S3 buckets).
func ARNAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	return parts[4]
}

// onlyDeniesInsecureTransport reports whether a Deny's only condition is aws:SecureTransport = false.
// Attackers using any AWS SDK send TLS requests, so such a Deny never blocks them.
func onlyDeniesInsecureTransport(conds models.ConditionMap) bool {
	if len(conds) != 1 {
		return false
	}
	keys, ok := conds["Bool"]
	if !ok || len(keys) != 1 {
		return false
	}
	for k, vals := range keys {
		return strings.EqualFold(k, "aws:SecureTransport") && len(vals) == 1 && strings.EqualFold(vals[0], "false")
	}
	return false
}

func hasUnconditional(matches []StatementMatch) bool {
	for _, m := range matches {
		if len(m.Conditions) == 0 {
			return true
		}
	}
	return false
}

// DiscoverRoleResourceGrants finds effective grants from an IAMRole to known AWS resources
// plus any wildcard ("*") resource statements.
func DiscoverRoleResourceGrants(
	role models.IAMRole,
	policyIndex map[string]models.IAMPolicy,
	resources []models.AWSResource,
) []RoleResourceGrant {
	policies, _ := CollectRolePolicies(role, policyIndex)
	identityActions := extractCandidateActions(policies)

	var grants []RoleResourceGrant

	// Evaluate against each concrete discovered AWS resource, including actions its own policy grants.
	for i := range resources {
		res := resources[i]
		candidates := identityActions
		if res.ResourcePolicy != nil {
			candidates = uniqueSorted(append(append([]string(nil), identityActions...), resourcePolicyActions(*res.ResourcePolicy, role.ARN)...))
		}
		if len(candidates) == 0 {
			continue
		}
		if grant, ok := evaluateRoleAgainstResource(role, policyIndex, candidates, policies, &res); ok {
			grants = append(grants, grant)
		}
	}

	// Also detect statements granting wildcard Resource: "*" (or NotResource) regardless of concrete inventory.
	if len(identityActions) > 0 {
		if wildcardGrant, ok := evaluateRoleWildcardGrant(role, policyIndex, policies); ok {
			grants = append(grants, wildcardGrant)
		}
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
	identityPolicies []models.IAMPolicy,
	res *models.AWSResource,
) (RoleResourceGrant, bool) {
	servicePrefix := resourceServicePrefix(res.Type)
	objectProbes := s3ObjectProbes(res, identityPolicies)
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
		if !eval.Allowed && eval.Status != models.AccessBlockedByDeny && isS3ObjectAction(act) {
			// Object actions are granted on bucket/key ARNs, not on the bucket ARN itself.
			for _, probe := range objectProbes {
				objectRes := *res
				objectRes.ARN = probe
				if e := EvaluateRoleAction(role, policyIndex, act, &objectRes); e.Allowed || e.Status == models.AccessBlockedByDeny {
					eval = e
					break
				}
			}
		}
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
			source := "IAMPolicy Statement"
			if m.FromResourcePolicy {
				source = "Resource Policy Statement"
			}
			evidence = append(evidence, models.Evidence{
				Source:  source,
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
			if strings.EqualFold(stmt.Effect, "Deny") && onlyDeniesInsecureTransport(stmt.Conditions) {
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

// resourcePolicyActions returns actions in Allow statements of a resource policy that name roleARN or its account.
func resourcePolicyActions(doc models.PolicyDocument, roleARN string) []string {
	var out []string
	for _, stmt := range doc.Statements {
		if strings.EqualFold(stmt.Effect, "Allow") && principalScope(stmt.Principals, roleARN) != scopeNone {
			out = append(out, stmt.Actions...)
		}
	}
	return out
}

// s3ObjectProbes returns object ARNs to evaluate object-level S3 actions against: every key pattern
// that a policy grants inside the bucket, plus bucket/*.
func s3ObjectProbes(res *models.AWSResource, identityPolicies []models.IAMPolicy) []string {
	if res.Type != models.ResourceS3Bucket || res.ARN == "" {
		return nil
	}
	prefix := res.ARN + "/"
	seen := map[string]struct{}{prefix + "*": {}}
	collect := func(doc models.PolicyDocument) {
		for _, stmt := range doc.Statements {
			for _, r := range stmt.Resources {
				if strings.HasPrefix(r, prefix) {
					seen[r] = struct{}{}
				}
			}
		}
	}
	for _, p := range identityPolicies {
		collect(p.Document)
	}
	if res.ResourcePolicy != nil {
		collect(*res.ResourcePolicy)
	}
	return mapKeysSorted(seen)
}

// isS3ObjectAction reports whether an S3 action (or action pattern) can apply to objects rather than the bucket.
func isS3ObjectAction(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	if !strings.HasPrefix(a, "s3:") && a != "*" {
		return false
	}
	return strings.ContainsAny(a, "*?") || strings.Contains(a, "object") ||
		a == "s3:abortmultipartupload" || a == "s3:listmultipartuploadparts"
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
