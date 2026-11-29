package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/policy"
	"github.com/iampath/iampath/pkg/models"
)

// Analyzer evaluates an attack graph and correlation result to produce security findings.
type Analyzer interface {
	Analyze(ctx context.Context, g *models.Graph, env *models.EnvironmentSnapshot, corr *correlate.CorrelationResult) (*models.AnalysisReport, error)
}

// DefaultAnalyzer runs IAMPath's built-in detection rules.
type DefaultAnalyzer struct{}

// NewAnalyzer returns a DefaultAnalyzer.
func NewAnalyzer() *DefaultAnalyzer {
	return &DefaultAnalyzer{}
}

var defaultLimitations = []string{
	"AWS Organizations Service Control Policies (SCPs) and IAM session policies are not evaluated.",
	"Runtime AWS condition context (source IP, tags, MFA, VPC endpoint) is not simulated; conditional policies are reported as CONDITION_CONSTRAINED or UNCERTAIN.",
	"S3 bucket, KMS key, and Secrets Manager resource policies are evaluated for Allow and Deny; S3 ACLs, access points, KMS grants, and VPC endpoint policies are not evaluated.",
}

// Analyze traverses attack paths and identity correlation data to produce a deterministic AnalysisReport.
func (a *DefaultAnalyzer) Analyze(
	ctx context.Context,
	g *models.Graph,
	env *models.EnvironmentSnapshot,
	corr *correlate.CorrelationResult,
) (*models.AnalysisReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g == nil || env == nil || corr == nil {
		return nil, fmt.Errorf("graph, snapshot, and correlation result must all be non-nil")
	}

	paths := graph.FindAttackPaths(g, 8)
	// Findings are keyed by workload and target, so the shortest path to each target becomes the reported one.
	sort.SliceStable(paths, func(i, j int) bool { return len(paths[i].Edges) < len(paths[j].Edges) })
	findings := make([]models.Finding, 0)
	seenFindingIDs := make(map[string]struct{})

	addFinding := func(f models.Finding) {
		if _, dup := seenFindingIDs[f.ID]; dup {
			return
		}
		seenFindingIDs[f.ID] = struct{}{}
		findings = append(findings, f)
	}

	// Rule 001 & 002: Attack-path findings from workloads to AWS resources / wildcards.
	for _, p := range paths {
		if p.EndNode.Type == models.NodeWildcardResource {
			// Rule 006: escalation to full account access.
			if p.Edges[len(p.Edges)-1].Type == models.EdgeCanEscalateTo {
				addFinding(buildEscalationFinding(g, p))
				continue
			}
			addFinding(buildWildcardFinding(g, p))
			continue
		}
		if f, ok := buildSensitiveResourceFinding(g, p); ok {
			addFinding(f)
		}
		if hasWildcardActionOnPath(p) {
			addFinding(buildWildcardActionOnConcreteFinding(g, p))
		}
	}

	// Rule 003: Overly permissive IRSA or Pod Identity trust policies reachable by workloads.
	for _, f := range buildTrustPolicyFindings(g, env, corr) {
		addFinding(f)
	}

	// Rule 004: Misconfigured identity links (diagnostic, no false-positive attack edge).
	for _, f := range buildMisconfiguredIdentityFindings(env, corr) {
		addFinding(f)
	}

	// Rule 005: Excessive Kubernetes RBAC permissions.
	for _, f := range buildExcessiveRBACFindings(env, corr) {
		addFinding(f)
	}

	sort.Slice(findings, func(i, j int) bool {
		ri := models.SeverityRank(findings[i].Severity)
		rj := models.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return findings[i].ID < findings[j].ID
	})

	bySev := map[string]int{
		string(models.SeverityCritical): 0,
		string(models.SeverityHigh):     0,
		string(models.SeverityMedium):   0,
		string(models.SeverityLow):      0,
		string(models.SeverityInfo):     0,
	}
	for _, f := range findings {
		bySev[string(f.Severity)]++
	}

	limitations := append([]string(nil), env.Limitations...)
	limitations = append(limitations, defaultLimitations...)

	genAt := env.CollectedAt
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}

	return &models.AnalysisReport{
		SchemaVersion: models.SchemaVersion,
		GeneratedAt:   genAt,
		Source:        env.Source,
		ClusterName:   env.Kubernetes.ClusterName,
		AccountID:     env.AWS.AccountID,
		Summary: models.AnalysisSummary{
			TotalWorkloads:    len(env.Kubernetes.Workloads),
			TotalIAMRoles:     len(env.AWS.IAMRoles),
			TotalAWSResources: len(env.AWS.Resources),
			TotalFindings:     len(findings),
			BySeverity:        bySev,
		},
		Findings:    findings,
		Warnings:    env.Warnings,
		Limitations: dedupStrings(limitations),
	}, nil
}

func buildSensitiveResourceFinding(g *models.Graph, p graph.AttackPath) (models.Finding, bool) {
	accessEdge := p.Edges[len(p.Edges)-1]
	effectiveStatus := effectivePathStatus(p)
	sev := classifyResourceSeverity(p.EndNode.Type, accessEdge.Actions, effectiveStatus)
	if sev == "" {
		return models.Finding{}, false
	}

	steps := toPathSteps(g, p)
	evidence := collectPathEvidence(p)
	lim := append([]string(nil), defaultLimitations...)
	if len(accessEdge.Conditions) > 0 {
		lim = append(lim, fmt.Sprintf("IAM permission is constrained by conditions: %s", strings.Join(accessEdge.Conditions, "; ")))
	}
	if pathHasEdgeType(p, models.EdgeCanPivotTo) {
		lim = append(lim, "Path includes an inferred Kubernetes RBAC lateral pivot between ServiceAccounts; actual exploitability depends on cluster RBAC and Pod Security configuration.")
	}
	escalations := pathEdgesOfType(p, models.EdgeCanEscalateTo)
	for _, e := range escalations {
		lim = append(lim, fmt.Sprintf("Path includes inferred privilege escalation %s -> %s via [%s]; IAMPath models well-known techniques and does not prove the calls would succeed under SCPs or runtime conditions.", e.Source, e.Target, strings.Join(e.Actions, ", ")))
	}
	chainHops := roleChainHops(g, p)
	if chainHops > 0 {
		lim = append(lim, fmt.Sprintf("Path includes %d inferred IAM role-chaining hop(s) via sts:AssumeRole; SCPs, session policies, and role-chaining session limits are not evaluated.", chainHops))
		for _, e := range p.Edges {
			if isRoleChainEdge(g, e) && len(e.Conditions) > 0 {
				lim = append(lim, fmt.Sprintf("Role chaining hop %s is constrained by trust or identity conditions: %s", e.Source+" -> "+e.Target, strings.Join(e.Conditions, "; ")))
			}
		}
	}

	explanation := fmt.Sprintf("Workload %s runs with a ServiceAccount whose AWS trust relationship was validated, granting effective role-level access (%s) to %s.", p.StartNode.Label, effectiveStatus, p.EndNode.Label)
	if pathHasEdgeType(p, models.EdgeCanPivotTo) {
		explanation = fmt.Sprintf("Workload %s can pivot laterally via Kubernetes RBAC to another ServiceAccount with validated AWS trust, granting effective role-level access (%s) to %s.", p.StartNode.Label, effectiveStatus, p.EndNode.Label)
	}
	if len(escalations) > 0 {
		explanation += fmt.Sprintf(" The path relies on %d IAM privilege escalation step(s): %s.", len(escalations), escalations[0].Explanation)
	}
	if chainHops > 0 {
		explanation += fmt.Sprintf(" Access is reached by chaining sts:AssumeRole through %d additional IAM role(s), so the workload's own role does not need any direct permission on the target.", chainHops)
	}

	rem := remediationForResource(p.StartNode.Label, p.EndNode, accessEdge.Actions)
	if len(escalations) > 0 {
		rem.Steps = append(escalationRemediationSteps(escalations), rem.Steps...)
	}
	if chainHops > 0 {
		rem.Steps = append([]string{
			"Break the sts:AssumeRole chain: remove sts:AssumeRole grants the workload role does not need, and scope any remaining grants to exact role ARNs.",
			"In trust policies of chained roles, name the specific role ARNs allowed to assume them instead of the account root, and add sts:ExternalId or aws:PrincipalTag conditions where possible.",
		}, rem.Steps...)
	}

	return models.Finding{
		ID:           findingID("IAMPATH-001", p.StartNode.ID, p.EndNode.ID),
		RuleID:       "IAMPATH-001",
		Title:        fmt.Sprintf("Workload %s can access %s %s", p.StartNode.Label, p.EndNode.Type, p.EndNode.Label),
		Severity:     sev,
		AccessStatus: effectiveStatus,
		Description:  fmt.Sprintf("Compromise of %s allows pivoting through Kubernetes/AWS identities to perform [%s] on %s.", p.StartNode.Label, strings.Join(accessEdge.Actions, ", "), p.EndNode.ID),
		AffectedResource: models.NodeRef{
			ID:   p.EndNode.ID,
			Type: p.EndNode.Type,
			Name: p.EndNode.Label,
		},
		AttackPath:  steps,
		Evidence:    evidence,
		Explanation: explanation,
		Limitations: lim,
		Remediation: rem,
	}, true
}

func buildWildcardFinding(g *models.Graph, p graph.AttackPath) models.Finding {
	accessEdge := p.Edges[len(p.Edges)-1]
	effectiveStatus := effectivePathStatus(p)
	sev := models.SeverityHigh
	for _, act := range accessEdge.Actions {
		if strings.TrimSpace(act) == "*" {
			sev = models.SeverityCritical
			break
		}
	}
	if effectiveStatus == models.AccessConditionConstrained && sev == models.SeverityCritical {
		sev = models.SeverityHigh
	}

	return models.Finding{
		ID:           findingID("IAMPATH-002", p.StartNode.ID, p.EndNode.ID),
		RuleID:       "IAMPATH-002",
		Title:        fmt.Sprintf("Workload %s has wildcard AWS resource permissions (*)", p.StartNode.Label),
		Severity:     sev,
		AccessStatus: effectiveStatus,
		Description:  fmt.Sprintf("Workload %s can assume an IAM Role granting actions [%s] on wildcard Resource \"*\".", p.StartNode.Label, strings.Join(accessEdge.Actions, ", ")),
		AffectedResource: models.NodeRef{
			ID:   p.EndNode.ID,
			Type: p.EndNode.Type,
			Name: p.EndNode.Label,
		},
		AttackPath:  toPathSteps(g, p),
		Evidence:    collectPathEvidence(p),
		Explanation: "Wildcard Resource \"*\" permissions expand blast radius across all matching AWS resources in the account.",
		Limitations: defaultLimitations,
		Remediation: models.Remediation{
			Summary: "Replace Resource \"*\" and wildcard actions with explicit resource ARNs and minimal required API actions.",
			Steps: []string{
				"Scope IAM policy Resource statements from \"*\" to the exact resource ARNs needed by the workload.",
				"Replace broad action patterns (e.g., \"*\" or \"s3:*\") with specific read/write actions.",
				"Attach an IAM Permissions Boundary to cap maximum effective privileges for workload roles.",
			},
		},
	}
}

func buildEscalationFinding(g *models.Graph, p graph.AttackPath) models.Finding {
	esc := p.Edges[len(p.Edges)-1]
	effectiveStatus := effectivePathStatus(p)
	sev := models.SeverityCritical
	if effectiveStatus != models.AccessEffectivePotential {
		sev = models.SeverityHigh
	}
	roleLabel := esc.Source
	if n, ok := g.Nodes[esc.Source]; ok {
		roleLabel = n.Label
	}

	lim := append([]string(nil), defaultLimitations...)
	lim = append(lim, "IAMPath models well-known IAM privilege-escalation techniques; SCPs, session policies, and runtime conditions can still block the IAM calls.")
	if len(esc.Conditions) > 0 {
		lim = append(lim, fmt.Sprintf("Escalation is constrained by conditions: %s", strings.Join(esc.Conditions, "; ")))
	}
	if pathHasEdgeType(p, models.EdgeCanPivotTo) {
		lim = append(lim, "Path includes an inferred Kubernetes RBAC lateral pivot between ServiceAccounts; actual exploitability depends on cluster RBAC and Pod Security configuration.")
	}

	return models.Finding{
		ID:           findingID("IAMPATH-006", p.StartNode.ID, p.EndNode.ID),
		RuleID:       "IAMPATH-006",
		Title:        fmt.Sprintf("Workload %s can escalate to full AWS account access", p.StartNode.Label),
		Severity:     sev,
		AccessStatus: effectiveStatus,
		Description:  fmt.Sprintf("Through IAM Role %s, %s can use [%s] to grant itself any permission in the account.", roleLabel, p.StartNode.Label, strings.Join(esc.Actions, ", ")),
		AffectedResource: models.NodeRef{
			ID:   esc.Source,
			Type: models.NodeIAMRole,
			Name: roleLabel,
		},
		AttackPath:  toPathSteps(g, p),
		Evidence:    collectPathEvidence(p),
		Explanation: esc.Explanation + ". Anyone who compromises this workload can make that role an administrator.",
		Limitations: lim,
		Remediation: models.Remediation{
			Summary: fmt.Sprintf("Remove %s's ability to change its own permissions.", roleLabel),
			Steps:   escalationRemediationSteps([]*models.Edge{esc}),
		},
	}
}

// escalationRemediationSteps returns fix steps for the IAM actions used by escalation edges.
func escalationRemediationSteps(edges []*models.Edge) []string {
	var steps []string
	seen := make(map[string]bool)
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			steps = append(steps, s)
		}
	}
	for _, e := range edges {
		for _, a := range e.Actions {
			switch strings.ToLower(a) {
			case "iam:putrolepolicy", "iam:attachrolepolicy", "iam:createpolicyversion":
				add(fmt.Sprintf("Remove %s from %s, or scope its Resource so it can never match the role itself or roles it can assume.", a, shortRoleName(e.Source)))
			case "iam:updateassumerolepolicy":
				add(fmt.Sprintf("Remove iam:UpdateAssumeRolePolicy from %s; workloads should not edit trust policies at runtime.", shortRoleName(e.Source)))
			case "iam:passrole":
				add(fmt.Sprintf("Scope iam:PassRole on %s to the exact roles it must pass, and add an iam:PassedToService condition.", shortRoleName(e.Source)))
			}
		}
	}
	add("Attach a permissions boundary to workload roles that denies IAM write actions (iam:Put*, iam:Attach*, iam:Create*, iam:Update*, iam:PassRole) except where explicitly needed.")
	add("Add a Service Control Policy denying IAM write actions for workload roles across the organization.")
	return steps
}

func shortRoleName(arn string) string {
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

func pathEdgesOfType(p graph.AttackPath, t models.EdgeType) []*models.Edge {
	var out []*models.Edge
	for _, e := range p.Edges {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

func buildWildcardActionOnConcreteFinding(g *models.Graph, p graph.AttackPath) models.Finding {
	accessEdge := p.Edges[len(p.Edges)-1]
	effectiveStatus := effectivePathStatus(p)
	return models.Finding{
		ID:           findingID("IAMPATH-002", p.StartNode.ID, p.EndNode.ID+"|wildcard-act"),
		RuleID:       "IAMPATH-002",
		Title:        fmt.Sprintf("Workload %s uses wildcard IAM actions on %s", p.StartNode.Label, p.EndNode.Label),
		Severity:     models.SeverityHigh,
		AccessStatus: effectiveStatus,
		Description:  fmt.Sprintf("IAM Role reachable from %s grants wildcard action(s) [%s] on %s.", p.StartNode.Label, strings.Join(accessEdge.Actions, ", "), p.EndNode.Label),
		AffectedResource: models.NodeRef{
			ID:   p.EndNode.ID,
			Type: p.EndNode.Type,
			Name: p.EndNode.Label,
		},
		AttackPath:  toPathSteps(g, p),
		Evidence:    collectPathEvidence(p),
		Explanation: "Service-level wildcards (such as s3:* or secretsmanager:*) include destructive, administrative, and policy-modifying actions beyond normal workload needs.",
		Limitations: defaultLimitations,
		Remediation: models.Remediation{
			Summary: "Eliminate service-wide wildcard actions in favor of least-privilege verbs.",
			Steps: []string{
				"Audit CloudTrail / IAM Access Advisor to determine the exact API actions used by this workload.",
				"Replace \"<service>:*\" with only the specific read/write actions required.",
			},
		},
	}
}

func buildTrustPolicyFindings(g *models.Graph, env *models.EnvironmentSnapshot, corr *correlate.CorrelationResult) []models.Finding {
	linksBySA := make(map[string][]correlate.IdentityLink)
	for _, l := range corr.IdentityLinks {
		if len(l.TrustFlags) > 0 {
			linksBySA[l.ServiceAccount.ID] = append(linksBySA[l.ServiceAccount.ID], l)
		}
	}

	var out []models.Finding
	for _, wl := range corr.WorkloadLinks {
		links := linksBySA[wl.ServiceAccount.ID]
		for _, l := range links {
			sev := trustFlagSeverity(l.TrustFlags)
			flagStrs := make([]string, len(l.TrustFlags))
			for i, fl := range l.TrustFlags {
				flagStrs[i] = string(fl)
			}

			wNodeID := wl.Workload.ID
			if wNodeID == "" {
				wNodeID = fmt.Sprintf("k8s:%s:ns/%s:%s/%s", env.Kubernetes.ClusterName, wl.Workload.Namespace, strings.ToLower(string(wl.Workload.Kind)), wl.Workload.Name)
			}
			saNodeID := wl.ServiceAccount.ID
			steps := buildShortTrustPath(g, wNodeID, saNodeID, l.Role.ARN)

			out = append(out, models.Finding{
				ID:           findingID("IAMPATH-003", wNodeID, l.Role.ARN),
				RuleID:       "IAMPATH-003",
				Title:        fmt.Sprintf("Overly permissive %s trust policy on role %s", l.Mechanism, l.Role.Name),
				Severity:     sev,
				AccessStatus: l.AccessStatus,
				Description:  fmt.Sprintf("IAM Role %s trusted by %s/%s has trust policy weaknesses: %s.", l.Role.Name, wl.ServiceAccount.Namespace, wl.ServiceAccount.Name, strings.Join(flagStrs, ", ")),
				AffectedResource: models.NodeRef{
					ID:   l.Role.ARN,
					Type: models.NodeIAMRole,
					Name: l.Role.Name,
				},
				AttackPath:  steps,
				Evidence:    l.Evidence,
				Explanation: "Weak trust conditions allow unintended ServiceAccounts, namespaces, or cross-cluster/confused-deputy principals to assume this IAM Role.",
				Remediation: trustRemediation(l.Mechanism, wl.ServiceAccount, l.Role),
			})
		}
	}
	return out
}

func buildMisconfiguredIdentityFindings(env *models.EnvironmentSnapshot, corr *correlate.CorrelationResult) []models.Finding {
	saWorkloads := make(map[string][]models.Workload)
	for _, wl := range corr.WorkloadLinks {
		saWorkloads[wl.ServiceAccount.ID] = append(saWorkloads[wl.ServiceAccount.ID], wl.Workload)
	}

	var out []models.Finding
	for _, m := range corr.MisconfiguredLinks {
		detail := m.Reason
		if wls := saWorkloads[m.ServiceAccount.ID]; len(wls) > 0 {
			names := make([]string, len(wls))
			for i, w := range wls {
				names[i] = fmt.Sprintf("%s/%s", w.Namespace, w.Name)
			}
			sort.Strings(names)
			detail = fmt.Sprintf("%s (referenced by workloads: %s)", m.Reason, strings.Join(names, ", "))
		}

		out = append(out, models.Finding{
			ID:           findingID("IAMPATH-004", m.ServiceAccount.ID, m.TargetRoleARN),
			RuleID:       "IAMPATH-004",
			Title:        fmt.Sprintf("Unverified %s identity link from %s/%s", m.Mechanism, m.ServiceAccount.Namespace, m.ServiceAccount.Name),
			Severity:     models.SeverityInfo,
			AccessStatus: models.AccessNotAllowed,
			Description:  detail,
			AffectedResource: models.NodeRef{
				ID:   m.ServiceAccount.ID,
				Type: models.NodeServiceAccount,
				Name: fmt.Sprintf("%s/%s", m.ServiceAccount.Namespace, m.ServiceAccount.Name),
			},
			Evidence:    m.Evidence,
			Explanation: "IAMPath verified that the Kubernetes configuration references an AWS role without a matching valid trust relationship; no active AWS attack path was created.",
			Remediation: models.Remediation{
				Summary: "Align the ServiceAccount annotation / Pod Identity association with the IAM role trust policy or remove stale references.",
				Steps: []string{
					fmt.Sprintf("Verify whether ServiceAccount %s/%s should assume %s in cluster %s.", m.ServiceAccount.Namespace, m.ServiceAccount.Name, m.TargetRoleARN, env.Kubernetes.ClusterName),
					"If unintended, remove the stale annotation or EKS Pod Identity association.",
				},
			},
		})
	}
	return out
}

func classifyResourceSeverity(t models.NodeType, actions []string, status models.AccessStatus) models.Severity {
	if status == models.AccessBlockedByDeny {
		return ""
	}
	sev := models.SeverityMedium
	switch t {
	case models.NodeSecretsManagerSecret:
		sev = models.SeverityMedium
		for _, a := range actions {
			la := strings.ToLower(a)
			if la == "*" || la == "secretsmanager:*" || policy.MatchWildcard(la, "secretsmanager:getsecretvalue", false) {
				sev = models.SeverityCritical
				break
			}
		}
	case models.NodeS3Bucket:
		for _, a := range actions {
			la := strings.ToLower(a)
			if la == "*" || la == "s3:*" ||
				policy.MatchWildcard(la, "s3:getobject", false) ||
				policy.MatchWildcard(la, "s3:putobject", false) ||
				policy.MatchWildcard(la, "s3:deleteobject", false) {
				sev = models.SeverityHigh
				break
			}
		}
	case models.NodeKMSKey:
		for _, a := range actions {
			la := strings.ToLower(a)
			if la == "*" || la == "kms:*" ||
				policy.MatchWildcard(la, "kms:decrypt", false) ||
				policy.MatchWildcard(la, "kms:putkeypolicy", false) {
				sev = models.SeverityHigh
				break
			}
		}
	case models.NodeRDSInstance:
		for _, a := range actions {
			la := strings.ToLower(a)
			if la == "*" || la == "rds:*" || la == "rds-db:connect" {
				sev = models.SeverityHigh
				break
			}
		}
	default:
		return ""
	}

	if status == models.AccessConditionConstrained || status == models.AccessUncertain {
		if sev == models.SeverityCritical {
			return models.SeverityHigh
		}
		if sev == models.SeverityHigh {
			return models.SeverityMedium
		}
	}
	return sev
}

func hasWildcardActionOnPath(p graph.AttackPath) bool {
	if len(p.Edges) == 0 {
		return false
	}
	for _, act := range p.Edges[len(p.Edges)-1].Actions {
		if policy.IsWildcardAction(act) {
			return true
		}
	}
	return false
}

func trustFlagSeverity(flags []correlate.TrustFlag) models.Severity {
	for _, f := range flags {
		if f == correlate.TrustFlagWildcardSubject || f == correlate.TrustFlagMissingSubjectCondition {
			return models.SeverityHigh
		}
	}
	for _, f := range flags {
		if f == correlate.TrustFlagMissingSourceGuard || f == correlate.TrustFlagMissingAudienceCondition {
			return models.SeverityMedium
		}
	}
	return models.SeverityLow
}

func remediationForResource(workloadLabel string, target *models.Node, actions []string) models.Remediation {
	return models.Remediation{
		Summary: fmt.Sprintf("Restrict %s access to %s (%s) to least privilege.", workloadLabel, target.Label, strings.Join(actions, ", ")),
		Steps: []string{
			fmt.Sprintf("Confirm %s strictly requires [%s] on %s.", workloadLabel, strings.Join(actions, ", "), target.ID),
			"Dedicate a single-purpose ServiceAccount and IAM Role per workload rather than sharing roles across services.",
			"Add resource-level policies (or KMS key policies) and IAM condition keys (such as aws:PrincipalTag or VPC endpoint restrictions) to limit credential misuse outside the cluster.",
		},
	}
}

func trustRemediation(mech correlate.IdentityMechanism, sa models.ServiceAccount, role models.IAMRole) models.Remediation {
	if mech == correlate.MechanismEKSPodIdentity {
		return models.Remediation{
			Summary: fmt.Sprintf("Add confused-deputy conditions (aws:SourceAccount / aws:SourceArn) to %s trust policy.", role.Name),
			Steps: []string{
				"Require StringEquals on aws:SourceAccount (your AWS account ID) and ArnEquals/ArnLike on aws:SourceArn (the specific EKS cluster ARN).",
				"Ensure both sts:AssumeRole and sts:TagSession are explicitly scoped to pods.eks.amazonaws.com.",
			},
		}
	}
	return models.Remediation{
		Summary: fmt.Sprintf("Pin IRSA trust policy on %s to exact ServiceAccount %s/%s and sts.amazonaws.com audience.", role.Name, sa.Namespace, sa.Name),
		Steps: []string{
			fmt.Sprintf("Use StringEquals (not StringLike with wildcards) for <oidc-issuer>:sub = \"system:serviceaccount:%s:%s\".", sa.Namespace, sa.Name),
			"Require StringEquals for <oidc-issuer>:aud = \"sts.amazonaws.com\".",
		},
	}
}

func toPathSteps(g *models.Graph, p graph.AttackPath) []models.PathStep {
	steps := make([]models.PathStep, 0, len(p.Edges))
	for _, e := range p.Edges {
		steps = append(steps, models.PathStep{
			FromNodeID: e.Source,
			EdgeID:     e.ID,
			EdgeType:   e.Type,
			ToNodeID:   e.Target,
			Reason:     e.Explanation,
		})
	}
	_ = g
	return steps
}

func buildShortTrustPath(g *models.Graph, workloadID, saID, roleARN string) []models.PathStep {
	var steps []models.PathStep
	for _, e := range g.Out[workloadID] {
		if e.Target == saID && e.Type == models.EdgeRunsAs {
			steps = append(steps, models.PathStep{
				FromNodeID: e.Source,
				EdgeID:     e.ID,
				EdgeType:   e.Type,
				ToNodeID:   e.Target,
				Reason:     e.Explanation,
			})
			break
		}
	}
	for _, e := range g.Out[saID] {
		if e.Target == roleARN && e.Type == models.EdgeAssumesRole {
			steps = append(steps, models.PathStep{
				FromNodeID: e.Source,
				EdgeID:     e.ID,
				EdgeType:   e.Type,
				ToNodeID:   e.Target,
				Reason:     e.Explanation,
			})
			break
		}
	}
	return steps
}

func collectPathEvidence(p graph.AttackPath) []models.Evidence {
	var out []models.Evidence
	seen := make(map[string]struct{})
	for _, e := range p.Edges {
		for _, ev := range e.Evidence {
			key := ev.Source + "|" + ev.Subject + "|" + ev.Detail
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, ev)
		}
	}
	return out
}

func findingID(ruleID, src, dst string) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + src + "|" + dst))
	return fmt.Sprintf("%s-%s", ruleID, hex.EncodeToString(sum[:6]))
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func effectivePathStatus(p graph.AttackPath) models.AccessStatus {
	status := models.AccessEffectivePotential
	for _, e := range p.Edges {
		switch e.AccessStatus {
		case models.AccessBlockedByDeny:
			return models.AccessBlockedByDeny
		case models.AccessNotAllowed:
			return models.AccessNotAllowed
		case models.AccessUncertain:
			status = models.AccessUncertain
		case models.AccessConditionConstrained:
			if status == models.AccessEffectivePotential {
				status = models.AccessConditionConstrained
			}
		}
	}
	return status
}

// roleChainHops counts ASSUMES_ROLE edges that start at an IAM role rather than a ServiceAccount.
func roleChainHops(g *models.Graph, p graph.AttackPath) int {
	n := 0
	for _, e := range p.Edges {
		if isRoleChainEdge(g, e) {
			n++
		}
	}
	return n
}

func isRoleChainEdge(g *models.Graph, e *models.Edge) bool {
	if e.Type != models.EdgeAssumesRole {
		return false
	}
	src, ok := g.Nodes[e.Source]
	return ok && src.Type == models.NodeIAMRole
}

func pathHasEdgeType(p graph.AttackPath, t models.EdgeType) bool {
	for _, e := range p.Edges {
		if e.Type == t {
			return true
		}
	}
	return false
}

func buildExcessiveRBACFindings(env *models.EnvironmentSnapshot, corr *correlate.CorrelationResult) []models.Finding {
	saWorkloads := make(map[string][]models.Workload)
	for _, wl := range corr.WorkloadLinks {
		saWorkloads[wl.ServiceAccount.ID] = append(saWorkloads[wl.ServiceAccount.ID], wl.Workload)
	}

	var out []models.Finding
	for _, grant := range corr.ExcessiveRBAC {
		sev := classifyRBACSeverity(grant)
		wNames := make([]string, 0, len(saWorkloads[grant.ServiceAccount.ID]))
		for _, w := range saWorkloads[grant.ServiceAccount.ID] {
			wNames = append(wNames, fmt.Sprintf("%s %s/%s", w.Kind, w.Namespace, w.Name))
		}
		sort.Strings(wNames)

		workloadDesc := "unattached ServiceAccount"
		if len(wNames) > 0 {
			workloadDesc = fmt.Sprintf("workload(s) [%s]", strings.Join(wNames, ", "))
		}

		out = append(out, models.Finding{
			ID:           findingID("IAMPATH-005", grant.ServiceAccount.ID, grant.Role.ID),
			RuleID:       "IAMPATH-005",
			Title:        fmt.Sprintf("Excessive Kubernetes RBAC permissions on ServiceAccount %s/%s (%s %s)", grant.ServiceAccount.Namespace, grant.ServiceAccount.Name, grant.Role.Kind, grant.Role.Name),
			Severity:     sev,
			AccessStatus: models.AccessEffectivePotential,
			Description:  fmt.Sprintf("ServiceAccount %s/%s (used by %s) is bound to %s/%s in scope %q: %s.", grant.ServiceAccount.Namespace, grant.ServiceAccount.Name, workloadDesc, grant.Role.Kind, grant.Role.Name, grant.Scope, strings.Join(grant.Reasons, "; ")),
			AffectedResource: models.NodeRef{
				ID:   grant.Role.ID,
				Type: models.NodeK8sRole,
				Name: fmt.Sprintf("%s %s", grant.Role.Kind, grant.Role.Name),
			},
			Evidence:    grant.Evidence,
			Explanation: fmt.Sprintf("Overly broad Kubernetes RBAC permissions in cluster %s allow privilege escalation or lateral movement to other ServiceAccounts and their cloud IAM roles.", env.Kubernetes.ClusterName),
			Remediation: models.Remediation{
				Summary: fmt.Sprintf("Scope down %s/%s and remove unnecessary RBAC privileges from %s/%s.", grant.Role.Kind, grant.Role.Name, grant.ServiceAccount.Namespace, grant.ServiceAccount.Name),
				Steps: []string{
					"Remove cluster-admin or wildcard (*/*) RoleBindings/ClusterRoleBindings from workload ServiceAccounts.",
					"Avoid granting serviceaccounts/token create, secrets read, pods/exec, or workload create permissions to general application pods.",
					"Scope Roles to specific resourceNames and namespaces wherever possible.",
				},
			},
		})
	}
	return out
}

func classifyRBACSeverity(grant correlate.ExcessiveRBACGrant) models.Severity {
	if grant.IsClusterAdmin {
		return models.SeverityCritical
	}
	joined := strings.ToLower(strings.Join(grant.Reasons, " "))
	if grant.Scope == "cluster" {
		return models.SeverityHigh
	}
	if strings.Contains(joined, "serviceaccounts/token") || strings.Contains(joined, "create or modify pods") || strings.Contains(joined, "wildcard") {
		return models.SeverityHigh
	}
	return models.SeverityMedium
}
