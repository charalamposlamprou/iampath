package correlate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iampath/iampath/internal/policy"
	"github.com/iampath/iampath/pkg/models"
)

// EscalationTechnique identifies a well-known IAM privilege-escalation pattern.
type EscalationTechnique string

const (
	EscalationPutRolePolicy          EscalationTechnique = "PUT_ROLE_POLICY"
	EscalationAttachRolePolicy       EscalationTechnique = "ATTACH_ROLE_POLICY"
	EscalationCreatePolicyVersion    EscalationTechnique = "CREATE_POLICY_VERSION"
	EscalationUpdateAssumeRolePolicy EscalationTechnique = "UPDATE_ASSUME_ROLE_POLICY"
	EscalationPassRoleLambda         EscalationTechnique = "PASS_ROLE_LAMBDA"
	EscalationPassRoleEC2            EscalationTechnique = "PASS_ROLE_EC2"
	EscalationPassRoleECS            EscalationTechnique = "PASS_ROLE_ECS"
	EscalationPassRoleGlue           EscalationTechnique = "PASS_ROLE_GLUE"
	EscalationPassRoleCloudFormation EscalationTechnique = "PASS_ROLE_CLOUDFORMATION"
)

// EscalationLink represents an inferred privilege escalation by an IAM role. A nil TargetRole means
// the source can grant itself any permission in the account; otherwise it obtains TargetRole's permissions.
type EscalationLink struct {
	SourceRole   models.IAMRole
	TargetRole   *models.IAMRole
	Technique    EscalationTechnique
	Actions      []string
	AccessStatus models.AccessStatus
	Conditions   []string
	Limitations  []string
	Evidence     []models.Evidence
	Explanation  string
}

// permissionRewrites are IAM actions that let a role change the permissions of a role it can act as.
var permissionRewrites = []struct {
	technique EscalationTechnique
	action    string
	verb      string
}{
	{EscalationPutRolePolicy, "iam:PutRolePolicy", "add an inline policy to"},
	{EscalationAttachRolePolicy, "iam:AttachRolePolicy", "attach any managed policy, such as AdministratorAccess, to"},
}

// passRoleRules describe services that run code as a passed role, and the actions needed to start that code.
var passRoleRules = []struct {
	technique  EscalationTechnique
	service    string
	label      string
	actions    []string
	limitation string
	uncertain  bool
}{
	{EscalationPassRoleLambda, "lambda.amazonaws.com", "a new Lambda function", []string{"lambda:CreateFunction", "lambda:InvokeFunction"}, "", false},
	{EscalationPassRoleEC2, "ec2.amazonaws.com", "a new EC2 instance", []string{"ec2:RunInstances"},
		"Launching an instance as the role also needs an instance profile that contains it; IAMPath does not collect instance profiles.", true},
	{EscalationPassRoleECS, "ecs-tasks.amazonaws.com", "a new ECS task", []string{"ecs:RegisterTaskDefinition", "ecs:RunTask"},
		"Running an ECS task also needs an existing cluster and network configuration.", false},
	{EscalationPassRoleGlue, "glue.amazonaws.com", "a new Glue development endpoint", []string{"glue:CreateDevEndpoint"}, "", false},
	{EscalationPassRoleCloudFormation, "cloudformation.amazonaws.com", "a new CloudFormation stack", []string{"cloudformation:CreateStack"}, "", false},
}

// correlateEscalations finds well-known IAM privilege-escalation paths. IAM write calls only act on the
// caller's own account, so every technique is limited to same-account targets. Role chains must already
// be correlated, because rewriting the permissions of a role the source can assume is also an escalation.
func correlateEscalations(env *models.EnvironmentSnapshot, res *CorrelationResult) {
	roles := env.AWS.IAMRoles
	if len(roles) == 0 {
		return
	}
	policyIndex := policy.IndexPolicies(env.AWS.IAMPolicies)
	canAssume := make(map[string]bool, len(res.RoleChains))
	for _, c := range res.RoleChains {
		canAssume[c.SourceRole.ARN+"|"+c.TargetRole.ARN] = true
	}

	for i := range roles {
		src := roles[i]
		policies, _ := policy.CollectRolePolicies(src, policyIndex)
		mentioned := make(map[string]bool)
		mentions := func(action string) bool {
			v, ok := mentioned[action]
			if !ok {
				v = policiesAllowAction(policies, action)
				mentioned[action] = v
			}
			return v
		}
		srcAcct := arnAccount(src.ARN)

		// 1. Rewrite the permissions of itself, or of a role it can assume, to obtain any permission.
		actingAs := []models.IAMRole{src}
		for _, x := range roles {
			if canAssume[src.ARN+"|"+x.ARN] {
				actingAs = append(actingAs, x)
			}
		}
		found := make(map[EscalationTechnique]bool)
		for _, x := range actingAs {
			if arnAccount(x.ARN) != srcAcct {
				continue
			}
			for _, rw := range permissionRewrites {
				if found[rw.technique] || !mentions(rw.action) {
					continue
				}
				if r, ok := allowedOn(src, policyIndex, rw.action, x.ARN); ok {
					found[rw.technique] = true
					res.Escalations = append(res.Escalations, fullAccessLink(src, x, rw.technique, rw.action, fmt.Sprintf("%s %s", rw.verb, roleRef(src, x)), r))
				}
			}
			if found[EscalationCreatePolicyVersion] || !mentions("iam:CreatePolicyVersion") {
				continue
			}
			for _, polARN := range x.AttachedPolicyARNs {
				if !isCustomerManaged(polARN, policyIndex) {
					continue
				}
				if r, ok := allowedOn(src, policyIndex, "iam:CreatePolicyVersion", polARN); ok {
					found[EscalationCreatePolicyVersion] = true
					verb := fmt.Sprintf("publish a new default version of policy %s attached to %s", shortName(polARN), roleRef(src, x))
					res.Escalations = append(res.Escalations, fullAccessLink(src, x, EscalationCreatePolicyVersion, "iam:CreatePolicyVersion", verb, r))
					break
				}
			}
		}

		// 2. Rewrite another role's trust policy to trust itself, then assume it.
		if mentions("iam:UpdateAssumeRolePolicy") {
			for j := range roles {
				x := roles[j]
				if x.ARN == src.ARN || arnAccount(x.ARN) != srcAcct || canAssume[src.ARN+"|"+x.ARN] {
					continue
				}
				if r, ok := allowedOn(src, policyIndex, "iam:UpdateAssumeRolePolicy", x.ARN); ok {
					res.Escalations = append(res.Escalations, EscalationLink{
						SourceRole:   src,
						TargetRole:   &roles[j],
						Technique:    EscalationUpdateAssumeRolePolicy,
						Actions:      []string{"iam:UpdateAssumeRolePolicy"},
						AccessStatus: weakestStatus([]models.AccessStatus{r.Status}),
						Conditions:   dedupSorted(r.Conditions),
						Limitations:  dedupSorted(r.Limitations),
						Evidence:     allowEvidence(r),
						Explanation:  fmt.Sprintf("IAM Role %s can rewrite the trust policy of IAM Role %s (iam:UpdateAssumeRolePolicy) to trust itself, then assume it", src.Name, x.Name),
					})
				}
			}
		}

		// 3. Pass another role to a compute service and run code with that role's permissions.
		if !mentions("iam:PassRole") {
			continue
		}
		for _, rule := range passRoleRules {
			computeResults, ok := allowAll(src, policyIndex, rule.actions, mentions)
			if !ok {
				continue
			}
			for j := range roles {
				x := roles[j]
				if x.ARN == src.ARN || arnAccount(x.ARN) != srcAcct || canAssume[src.ARN+"|"+x.ARN] || !trustsService(x.AssumeRolePolicy, rule.service) {
					continue
				}
				pass, ok := allowedOn(src, policyIndex, "iam:PassRole", x.ARN)
				if !ok {
					continue
				}
				results := append([]policy.RoleAccessResult{pass}, computeResults...)
				statuses := make([]models.AccessStatus, 0, len(results)+1)
				var conditions, limitations []string
				var evidence []models.Evidence
				for _, r := range results {
					statuses = append(statuses, r.Status)
					conditions = append(conditions, r.Conditions...)
					limitations = append(limitations, r.Limitations...)
					evidence = append(evidence, allowEvidence(r)...)
				}
				if rule.uncertain {
					statuses = append(statuses, models.AccessUncertain)
				}
				if rule.limitation != "" {
					limitations = append(limitations, rule.limitation)
				}
				evidence = append(evidence, models.Evidence{
					Source:  "IAMRole TrustPolicy",
					Subject: x.ARN,
					Detail:  fmt.Sprintf("Allows sts:AssumeRole for Service %s", rule.service),
				})
				res.Escalations = append(res.Escalations, EscalationLink{
					SourceRole:   src,
					TargetRole:   &roles[j],
					Technique:    rule.technique,
					Actions:      append([]string{"iam:PassRole"}, rule.actions...),
					AccessStatus: weakestStatus(statuses),
					Conditions:   dedupSorted(conditions),
					Limitations:  dedupSorted(limitations),
					Evidence:     dedupEvidence(evidence),
					Explanation:  fmt.Sprintf("IAM Role %s can pass IAM Role %s to %s (iam:PassRole with %s) and run code with its permissions", src.Name, x.Name, rule.label, strings.Join(rule.actions, ", ")),
				})
			}
		}
	}

	sort.SliceStable(res.Escalations, func(i, j int) bool {
		a, b := res.Escalations[i], res.Escalations[j]
		if a.SourceRole.ARN != b.SourceRole.ARN {
			return a.SourceRole.ARN < b.SourceRole.ARN
		}
		if a.Technique != b.Technique {
			return a.Technique < b.Technique
		}
		return escalationTarget(a) < escalationTarget(b)
	})
}

// fullAccessLink builds a link for rewriting the permissions of target, a role src can act as.
func fullAccessLink(src, target models.IAMRole, technique EscalationTechnique, action, how string, r policy.RoleAccessResult) EscalationLink {
	statuses := []models.AccessStatus{r.Status}
	limitations := append([]string(nil), r.Limitations...)
	if target.PermissionsBoundaryARN != "" {
		statuses = append(statuses, models.AccessUncertain)
		limitations = append(limitations, fmt.Sprintf("Permissions boundary %s on %s caps what newly granted policies can allow", target.PermissionsBoundaryARN, target.Name))
	}
	return EscalationLink{
		SourceRole:   src,
		Technique:    technique,
		Actions:      []string{action},
		AccessStatus: weakestStatus(statuses),
		Conditions:   dedupSorted(r.Conditions),
		Limitations:  dedupSorted(limitations),
		Evidence:     allowEvidence(r),
		Explanation:  fmt.Sprintf("IAM Role %s can %s (%s), granting itself any permission in the account", src.Name, how, action),
	}
}

func roleRef(src, target models.IAMRole) string {
	if src.ARN == target.ARN {
		return "its own role"
	}
	return fmt.Sprintf("IAM Role %s, which it can also assume,", target.Name)
}

func allowedOn(role models.IAMRole, policyIndex map[string]models.IAMPolicy, action, resourceARN string) (policy.RoleAccessResult, bool) {
	var res *models.AWSResource
	if resourceARN != "" {
		res = &models.AWSResource{ARN: resourceARN}
	}
	r := policy.EvaluateRoleAction(role, policyIndex, action, res)
	return r, r.Allowed
}

// allowAll evaluates every action against Resource "*", returning false if any is not allowed.
func allowAll(role models.IAMRole, policyIndex map[string]models.IAMPolicy, actions []string, mentions func(string) bool) ([]policy.RoleAccessResult, bool) {
	out := make([]policy.RoleAccessResult, 0, len(actions))
	for _, a := range actions {
		if !mentions(a) {
			return nil, false
		}
		r, ok := allowedOn(role, policyIndex, a, "")
		if !ok {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

// policiesAllowAction is a cheap prefilter: does any Allow statement name the action, whatever its resource?
func policiesAllowAction(policies []models.IAMPolicy, action string) bool {
	for _, p := range policies {
		for _, stmt := range p.Document.Statements {
			if strings.EqualFold(stmt.Effect, "Allow") && policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, action) {
				return true
			}
		}
	}
	return false
}

func trustsService(doc models.PolicyDocument, service string) bool {
	for _, stmt := range doc.Statements {
		if strings.EqualFold(stmt.Effect, "Allow") &&
			policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, assumeRoleAction) &&
			matchesServicePrincipal(stmt.Principals, service) {
			return true
		}
	}
	return false
}

// isCustomerManaged reports whether a policy ARN can be versioned by the account (AWS-managed policies cannot).
func isCustomerManaged(arn string, policyIndex map[string]models.IAMPolicy) bool {
	if p, ok := policyIndex[arn]; ok && p.IsAWSManaged {
		return false
	}
	return !strings.Contains(arn, ":iam::aws:policy/")
}

func allowEvidence(r policy.RoleAccessResult) []models.Evidence {
	out := make([]models.Evidence, 0, len(r.AllowingMatches))
	for _, m := range r.AllowingMatches {
		label := m.PolicyName
		if m.PolicyARN != "" {
			label = m.PolicyARN
		}
		out = append(out, models.Evidence{
			Source:  "IAMPolicy Statement",
			Subject: label,
			Detail:  fmt.Sprintf("Allow %s on %s", strings.Join(m.Actions, ","), strings.Join(m.Resources, ",")),
		})
	}
	return out
}

func dedupEvidence(in []models.Evidence) []models.Evidence {
	seen := make(map[models.Evidence]struct{}, len(in))
	out := make([]models.Evidence, 0, len(in))
	for _, ev := range in {
		if _, ok := seen[ev]; ok {
			continue
		}
		seen[ev] = struct{}{}
		out = append(out, ev)
	}
	return out
}

func escalationTarget(l EscalationLink) string {
	if l.TargetRole == nil {
		return ""
	}
	return l.TargetRole.ARN
}

func shortName(arn string) string {
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}
