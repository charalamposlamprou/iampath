package correlate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iampath/iampath/internal/policy"
	"github.com/iampath/iampath/pkg/models"
)

const assumeRoleAction = "sts:AssumeRole"

// RoleChainLink represents an inferred IAMRole -> IAMRole sts:AssumeRole hop.
type RoleChainLink struct {
	SourceRole   models.IAMRole
	TargetRole   models.IAMRole
	AccessStatus models.AccessStatus
	Conditions   []string
	Limitations  []string
	Evidence     []models.Evidence
	Explanation  string
}

// roleTrustMatch summarizes how a target role's trust policy treats a source role principal.
type roleTrustMatch struct {
	allowed         bool
	direct          bool // trust names the role ARN or "*", rather than delegating to the account
	conditions      []string
	principal       string
	conditionalDeny bool
	denied          bool
}

// correlateRoleChains finds role-to-role sts:AssumeRole hops. A hop requires the target's trust policy
// to admit the source role and, unless that trust names the role directly within the same account,
// an identity-policy Allow on the source role. Explicit Deny in either policy blocks the hop.
func correlateRoleChains(env *models.EnvironmentSnapshot, res *CorrelationResult) {
	roles := env.AWS.IAMRoles
	if len(roles) < 2 {
		return
	}
	policyIndex := policy.IndexPolicies(env.AWS.IAMPolicies)

	for _, src := range roles {
		for _, dst := range roles {
			if src.ARN == dst.ARN {
				continue
			}
			if link, ok := evaluateRoleChain(src, dst, policyIndex); ok {
				res.RoleChains = append(res.RoleChains, link)
			}
		}
	}
	sort.Slice(res.RoleChains, func(i, j int) bool {
		if res.RoleChains[i].SourceRole.ARN != res.RoleChains[j].SourceRole.ARN {
			return res.RoleChains[i].SourceRole.ARN < res.RoleChains[j].SourceRole.ARN
		}
		return res.RoleChains[i].TargetRole.ARN < res.RoleChains[j].TargetRole.ARN
	})
}

func evaluateRoleChain(src, dst models.IAMRole, policyIndex map[string]models.IAMPolicy) (RoleChainLink, bool) {
	trust := matchRoleTrust(dst.AssumeRolePolicy, src.ARN)
	if trust.denied || !trust.allowed {
		return RoleChainLink{}, false
	}

	identity := policy.EvaluateRoleAction(src, policyIndex, assumeRoleAction, &models.AWSResource{ARN: dst.ARN, Name: dst.Name})
	if identity.Status == models.AccessBlockedByDeny {
		return RoleChainLink{}, false
	}

	evidence := []models.Evidence{{
		Source:  "IAMRole TrustPolicy",
		Subject: dst.ARN,
		Detail:  fmt.Sprintf("Allows %s for AWS principal %s", assumeRoleAction, trust.principal),
	}}
	conditions := append([]string(nil), trust.conditions...)
	limitations := append([]string(nil), identity.Limitations...)
	var statuses []models.AccessStatus
	var explanation string

	srcAcct := arnAccount(src.ARN)
	switch {
	case identity.Allowed:
		statuses = append(statuses, identity.Status)
		conditions = append(conditions, identity.Conditions...)
		for _, m := range identity.AllowingMatches {
			label := m.PolicyName
			if m.PolicyARN != "" {
				label = m.PolicyARN
			}
			evidence = append(evidence, models.Evidence{
				Source:  "IAMPolicy Statement",
				Subject: label,
				Detail:  fmt.Sprintf("Allow %s on %s", strings.Join(m.Actions, ","), strings.Join(m.Resources, ",")),
			})
		}
		explanation = fmt.Sprintf("IAM Role %s can assume IAM Role %s: its identity policy allows %s and the target trust policy admits %s", src.Name, dst.Name, assumeRoleAction, trust.principal)
	case trust.direct && srcAcct != "" && srcAcct == arnAccount(dst.ARN):
		// Same-account trust naming the role is sufficient on its own, but a permissions boundary still caps it.
		// Unresolved managed policies or boundaries could hold a Deny, so they make the hop uncertain.
		if len(identity.Limitations) > 0 {
			statuses = append(statuses, models.AccessUncertain)
		}
		if src.PermissionsBoundaryARN != "" {
			if bp, ok := policyIndex[src.PermissionsBoundaryARN]; ok {
				boundaryOnly := models.IAMRole{ARN: src.ARN, Name: src.Name, InlinePolicies: []models.IAMPolicy{bp}}
				bEval := policy.EvaluateRoleAction(boundaryOnly, nil, assumeRoleAction, &models.AWSResource{ARN: dst.ARN, Name: dst.Name})
				if !bEval.Allowed {
					return RoleChainLink{}, false
				}
				statuses = append(statuses, bEval.Status)
				conditions = append(conditions, bEval.Conditions...)
			}
		}
		explanation = fmt.Sprintf("IAM Role %s can assume IAM Role %s: the same-account trust policy names %s directly, which grants %s without an identity-policy Allow", src.Name, dst.Name, trust.principal, assumeRoleAction)
	default:
		return RoleChainLink{}, false
	}

	if len(trust.conditions) > 0 {
		statuses = append(statuses, models.AccessConditionConstrained)
	}
	if trust.conditionalDeny {
		statuses = append(statuses, models.AccessUncertain)
		limitations = append(limitations, fmt.Sprintf("trust policy on %s contains a conditional Deny for %s that requires runtime context", dst.Name, src.Name))
	}

	return RoleChainLink{
		SourceRole:   src,
		TargetRole:   dst,
		AccessStatus: weakestStatus(statuses),
		Conditions:   dedupSorted(conditions),
		Limitations:  dedupSorted(limitations),
		Evidence:     evidence,
		Explanation:  explanation,
	}, true
}

// matchRoleTrust evaluates trust-policy statements for sts:AssumeRole by roleARN, preferring
// direct, unconditional Allow statements when several match.
func matchRoleTrust(doc models.PolicyDocument, roleARN string) roleTrustMatch {
	var out roleTrustMatch
	bestScore := -1
	for _, stmt := range doc.Statements {
		if !policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, assumeRoleAction) {
			continue
		}
		principal, direct, ok := matchRolePrincipal(stmt.Principals, roleARN)
		if !ok {
			continue
		}
		conds := policy.FormatConditions(stmt.Conditions)
		switch {
		case strings.EqualFold(stmt.Effect, "Deny"):
			if len(conds) == 0 {
				out.denied = true
			} else {
				out.conditionalDeny = true
			}
		case strings.EqualFold(stmt.Effect, "Allow"):
			score := 0
			if direct {
				score += 2
			}
			if len(conds) == 0 {
				score++
			}
			if score > bestScore {
				bestScore = score
				out.allowed = true
				out.direct = direct
				out.conditions = conds
				out.principal = principal
			}
		}
	}
	return out
}

// matchRolePrincipal reports whether a Principal element admits roleARN, and whether it does so
// directly (role ARN or "*") rather than by trusting the role's account.
func matchRolePrincipal(p models.PrincipalMap, roleARN string) (principal string, direct bool, ok bool) {
	if vals, found := p["*"]; found && policy.MatchAny(vals, "*", true) {
		return "*", true, true
	}
	acct := arnAccount(roleARN)
	root := fmt.Sprintf("arn:%s:iam::%s:root", arnPartition(roleARN), acct)
	delegated := ""
	for _, v := range p["AWS"] {
		v = strings.TrimSpace(v)
		switch {
		case v == "*" || v == roleARN:
			return v, true, true
		case acct != "" && (v == root || v == acct):
			delegated = v
		}
	}
	if delegated != "" {
		return delegated, false, true
	}
	return "", false, false
}

func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 {
		return ""
	}
	return parts[4]
}

func arnPartition(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[1] == "" {
		return "aws"
	}
	return parts[1]
}

// weakestStatus returns the least certain status: UNCERTAIN > CONDITION_CONSTRAINED > EFFECTIVE_POTENTIAL.
func weakestStatus(statuses []models.AccessStatus) models.AccessStatus {
	out := models.AccessEffectivePotential
	for _, s := range statuses {
		switch s {
		case models.AccessUncertain:
			return models.AccessUncertain
		case models.AccessConditionConstrained:
			out = models.AccessConditionConstrained
		}
	}
	return out
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok || s == "" {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
