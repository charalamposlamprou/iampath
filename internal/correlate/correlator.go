package correlate

import (
	"context"
	"fmt"
	"strings"

	"github.com/iampath/iampath/internal/policy"
	"github.com/iampath/iampath/pkg/models"
)

const irsaRoleAnnotation = "eks.amazonaws.com/role-arn"

// IdentityMechanism identifies how a Kubernetes ServiceAccount maps to an AWS IAM Role.
type IdentityMechanism string

const (
	MechanismIRSA           IdentityMechanism = "IRSA"
	MechanismEKSPodIdentity IdentityMechanism = "EKS_POD_IDENTITY"
)

// TrustFlag captures specific weaknesses detected in an IAM Role trust policy.
type TrustFlag string

const (
	TrustFlagWildcardSubject          TrustFlag = "WILDCARD_IRSA_SUBJECT"
	TrustFlagMissingSubjectCondition  TrustFlag = "MISSING_IRSA_SUBJECT_CONDITION"
	TrustFlagMissingAudienceCondition TrustFlag = "MISSING_IRSA_AUDIENCE_CONDITION"
	TrustFlagMissingSourceGuard       TrustFlag = "MISSING_POD_IDENTITY_SOURCE_GUARD"
	TrustFlagMissingTagSession        TrustFlag = "MISSING_POD_IDENTITY_TAG_SESSION"
)

// WorkloadLink represents a Workload -> ServiceAccount association.
type WorkloadLink struct {
	Workload           models.Workload
	ServiceAccount     models.ServiceAccount
	ServiceAccountMiss bool
}

// IdentityLink represents a validated ServiceAccount -> IAMRole association.
type IdentityLink struct {
	ServiceAccount models.ServiceAccount
	Role           models.IAMRole
	Mechanism      IdentityMechanism
	AccessStatus   models.AccessStatus
	Conditions     []string
	TrustFlags     []TrustFlag
	Evidence       []models.Evidence
	Explanation    string
}

// MisconfiguredLink records an SA annotation or Pod Identity association that does not have valid AWS trust.
type MisconfiguredLink struct {
	ServiceAccount models.ServiceAccount
	TargetRoleARN  string
	Mechanism      IdentityMechanism
	Reason         string
	Evidence       []models.Evidence
}

// CorrelationResult holds all validated and misconfigured Kubernetes-to-AWS identity links.
type CorrelationResult struct {
	WorkloadLinks      []WorkloadLink
	IdentityLinks      []IdentityLink
	MisconfiguredLinks []MisconfiguredLink
	RBACBindings       []RBACBindingLink
	RBACPivots         []RBACPivot
	ExcessiveRBAC      []ExcessiveRBACGrant
	RoleChains         []RoleChainLink
	Escalations        []EscalationLink
}

// Correlator validates identity relationships across Kubernetes and AWS snapshots.
type Correlator interface {
	Correlate(ctx context.Context, env *models.EnvironmentSnapshot) (*CorrelationResult, error)
}

// DefaultCorrelator implements IRSA and EKS Pod Identity correlation.
type DefaultCorrelator struct{}

// NewCorrelator returns the default Kubernetes-to-AWS identity correlator.
func NewCorrelator() *DefaultCorrelator {
	return &DefaultCorrelator{}
}

// Correlate connects Workloads -> ServiceAccounts -> IAMRoles with trust-policy validation.
func (c *DefaultCorrelator) Correlate(ctx context.Context, env *models.EnvironmentSnapshot) (*CorrelationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if env == nil {
		return nil, fmt.Errorf("environment snapshot must not be nil")
	}

	res := &CorrelationResult{}

	saIndex := make(map[string]models.ServiceAccount, len(env.Kubernetes.ServiceAccounts))
	for _, sa := range env.Kubernetes.ServiceAccounts {
		saIndex[saKey(sa.Namespace, sa.Name)] = sa
	}

	roleIndex := make(map[string]models.IAMRole, len(env.AWS.IAMRoles))
	for _, r := range env.AWS.IAMRoles {
		roleIndex[r.ARN] = r
	}

	oidcByURL := make(map[string]models.OIDCProvider, len(env.AWS.OIDCProviders))
	for _, p := range env.AWS.OIDCProviders {
		oidcByURL[normalizeOIDCURL(p.URL)] = p
	}

	// 1. Workload -> ServiceAccount links.
	for _, w := range env.Kubernetes.Workloads {
		saName := w.ServiceAccountName
		if saName == "" {
			saName = "default"
		}
		sa, ok := saIndex[saKey(w.Namespace, saName)]
		if !ok {
			sa = models.ServiceAccount{
				ID:        fmt.Sprintf("k8s:%s:ns/%s:sa/%s", env.Kubernetes.ClusterName, w.Namespace, saName),
				Namespace: w.Namespace,
				Name:      saName,
			}
		}
		res.WorkloadLinks = append(res.WorkloadLinks, WorkloadLink{
			Workload:           w,
			ServiceAccount:     sa,
			ServiceAccountMiss: !ok,
		})
	}

	clusterOIDC := resolveClusterOIDC(env)

	// 2. IRSA correlation (ServiceAccount annotation + OIDC provider + IAM Role trust policy).
	for _, sa := range env.Kubernetes.ServiceAccounts {
		roleARN := strings.TrimSpace(sa.Annotations[irsaRoleAnnotation])
		if roleARN == "" {
			continue
		}
		link, misconfig := validateIRSA(sa, roleARN, clusterOIDC, oidcByURL, roleIndex)
		if link != nil {
			res.IdentityLinks = append(res.IdentityLinks, *link)
		}
		if misconfig != nil {
			res.MisconfiguredLinks = append(res.MisconfiguredLinks, *misconfig)
		}
	}

	// 3. EKS Pod Identity correlation (PodIdentityAssociation + pods.eks.amazonaws.com trust).
	for _, assoc := range env.AWS.PodIdentityAssociations {
		if env.Kubernetes.ClusterName != "" && assoc.ClusterName != "" && assoc.ClusterName != env.Kubernetes.ClusterName {
			continue
		}
		// Cluster names are only unique per region, so a same-named cluster elsewhere is a different cluster.
		if !sameRegion(env.Kubernetes.Region, assoc.Region) {
			continue
		}
		sa, ok := saIndex[saKey(assoc.Namespace, assoc.ServiceAccount)]
		if !ok {
			sa = models.ServiceAccount{
				ID:        fmt.Sprintf("k8s:%s:ns/%s:sa/%s", env.Kubernetes.ClusterName, assoc.Namespace, assoc.ServiceAccount),
				Namespace: assoc.Namespace,
				Name:      assoc.ServiceAccount,
			}
		}
		link, misconfig := validatePodIdentity(sa, assoc, env.AWS.AccountID, roleIndex)
		if link != nil {
			res.IdentityLinks = append(res.IdentityLinks, *link)
		}
		if misconfig != nil {
			res.MisconfiguredLinks = append(res.MisconfiguredLinks, *misconfig)
		}
	}

	// 4. Kubernetes RBAC bindings, lateral pivot edges, and excessive RBAC grants.
	correlateRBAC(env, res)

	// 5. IAM role-to-role sts:AssumeRole chaining.
	correlateRoleChains(env, res)

	// 6. IAM privilege escalation (depends on role chains).
	correlateEscalations(env, res)

	return res, nil
}

func validateIRSA(
	sa models.ServiceAccount,
	roleARN string,
	clusterOIDC string,
	oidcByURL map[string]models.OIDCProvider,
	roleIndex map[string]models.IAMRole,
) (*IdentityLink, *MisconfiguredLink) {
	role, exists := roleIndex[roleARN]
	if !exists {
		return nil, &MisconfiguredLink{
			ServiceAccount: sa,
			TargetRoleARN:  roleARN,
			Mechanism:      MechanismIRSA,
			Reason:         fmt.Sprintf("ServiceAccount %s/%s annotates %s=%s, but IAM role was not found in AWS snapshot", sa.Namespace, sa.Name, irsaRoleAnnotation, roleARN),
			Evidence: []models.Evidence{{
				Source:  "ServiceAccount Annotation",
				Subject: sa.ID,
				Detail:  fmt.Sprintf("%s: %s", irsaRoleAnnotation, roleARN),
			}},
		}
	}

	if clusterOIDC == "" {
		return nil, &MisconfiguredLink{
			ServiceAccount: sa,
			TargetRoleARN:  roleARN,
			Mechanism:      MechanismIRSA,
			Reason:         "Cluster OIDC issuer URL is unavailable; cannot validate IRSA trust relationship",
			Evidence: []models.Evidence{{
				Source:  "ServiceAccount Annotation",
				Subject: sa.ID,
				Detail:  fmt.Sprintf("%s: %s", irsaRoleAnnotation, roleARN),
			}},
		}
	}

	normOIDC := normalizeOIDCURL(clusterOIDC)
	oidcProvider, oidcRegistered := oidcByURL[normOIDC]
	if !oidcRegistered {
		return nil, &MisconfiguredLink{
			ServiceAccount: sa,
			TargetRoleARN:  roleARN,
			Mechanism:      MechanismIRSA,
			Reason:         fmt.Sprintf("Cluster OIDC issuer %q is not registered as an IAM OIDC provider in AWS snapshot", normOIDC),
			Evidence: []models.Evidence{{
				Source:  "Cluster OIDC Issuer",
				Subject: sa.ID,
				Detail:  normOIDC,
			}},
		}
	}

	expectedSub := fmt.Sprintf("system:serviceaccount:%s:%s", sa.Namespace, sa.Name)
	subKey := normOIDC + ":sub"
	audKey := normOIDC + ":aud"

	// Check for explicit Deny on sts:AssumeRoleWithWebIdentity for this federated provider.
	for _, stmt := range role.AssumeRolePolicy.Statements {
		if !strings.EqualFold(stmt.Effect, "Deny") {
			continue
		}
		if policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, "sts:AssumeRoleWithWebIdentity") &&
			matchesFederatedPrincipal(stmt.Principals, oidcProvider.ARN) &&
			len(stmt.Conditions) == 0 {
			return nil, &MisconfiguredLink{
				ServiceAccount: sa,
				TargetRoleARN:  roleARN,
				Mechanism:      MechanismIRSA,
				Reason:         fmt.Sprintf("IAM role %s trust policy contains an unconditional explicit Deny for %s", role.Name, oidcProvider.ARN),
				Evidence: []models.Evidence{{
					Source:  "IAMRole TrustPolicy",
					Subject: role.ARN,
					Detail:  "Explicit Deny on sts:AssumeRoleWithWebIdentity",
				}},
			}
		}
	}

	for _, stmt := range role.AssumeRolePolicy.Statements {
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}
		if !policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, "sts:AssumeRoleWithWebIdentity") {
			continue
		}
		if !matchesFederatedPrincipal(stmt.Principals, oidcProvider.ARN) {
			continue
		}

		var flags []TrustFlag
		audOK, hasAud := checkConditionKey(stmt.Conditions, audKey, "sts.amazonaws.com")
		if !audOK {
			continue
		}
		if !hasAud {
			flags = append(flags, TrustFlagMissingAudienceCondition)
		}

		subOK, hasSub, isWildcardSub := checkIRSASubject(stmt.Conditions, subKey, expectedSub)
		if !subOK {
			continue
		}
		if !hasSub {
			flags = append(flags, TrustFlagMissingSubjectCondition)
		} else if isWildcardSub {
			flags = append(flags, TrustFlagWildcardSubject)
		}

		conds := policy.FormatConditions(stmt.Conditions)
		return &IdentityLink{
			ServiceAccount: sa,
			Role:           role,
			Mechanism:      MechanismIRSA,
			AccessStatus:   models.AccessEffectivePotential,
			Conditions:     conds,
			TrustFlags:     flags,
			Explanation:    fmt.Sprintf("ServiceAccount %s/%s can assume IAM Role %s via IRSA (OIDC issuer %s verified)", sa.Namespace, sa.Name, role.Name, normOIDC),
			Evidence: []models.Evidence{
				{
					Source:  "ServiceAccount Annotation",
					Subject: sa.ID,
					Detail:  fmt.Sprintf("%s: %s", irsaRoleAnnotation, roleARN),
				},
				{
					Source:  "IAMRole TrustPolicy",
					Subject: role.ARN,
					Detail:  fmt.Sprintf("Allows sts:AssumeRoleWithWebIdentity for Federated %s (%s)", oidcProvider.ARN, strings.Join(conds, "; ")),
				},
			},
		}, nil
	}

	return nil, &MisconfiguredLink{
		ServiceAccount: sa,
		TargetRoleARN:  roleARN,
		Mechanism:      MechanismIRSA,
		Reason:         fmt.Sprintf("ServiceAccount %s/%s references %s, but role trust policy does not allow OIDC subject %q", sa.Namespace, sa.Name, role.Name, expectedSub),
		Evidence: []models.Evidence{
			{
				Source:  "ServiceAccount Annotation",
				Subject: sa.ID,
				Detail:  fmt.Sprintf("%s: %s", irsaRoleAnnotation, roleARN),
			},
			{
				Source:  "IAMRole TrustPolicy",
				Subject: role.ARN,
				Detail:  fmt.Sprintf("No matching Allow statement for Federated=%s and sub=%s", oidcProvider.ARN, expectedSub),
			},
		},
	}
}

func validatePodIdentity(
	sa models.ServiceAccount,
	assoc models.PodIdentityAssociation,
	accountID string,
	roleIndex map[string]models.IAMRole,
) (*IdentityLink, *MisconfiguredLink) {
	role, exists := roleIndex[assoc.RoleARN]
	if !exists {
		return nil, &MisconfiguredLink{
			ServiceAccount: sa,
			TargetRoleARN:  assoc.RoleARN,
			Mechanism:      MechanismEKSPodIdentity,
			Reason:         fmt.Sprintf("EKS Pod Identity association %s maps %s/%s to %s, but IAM role was not found", assoc.AssociationID, assoc.Namespace, assoc.ServiceAccount, assoc.RoleARN),
			Evidence: []models.Evidence{{
				Source:  "EKS PodIdentityAssociation",
				Subject: assoc.AssociationID,
				Detail:  fmt.Sprintf("%s/%s -> %s", assoc.Namespace, assoc.ServiceAccount, assoc.RoleARN),
			}},
		}
	}

	const podIdentitySvc = "pods.eks.amazonaws.com"
	for _, stmt := range role.AssumeRolePolicy.Statements {
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}
		if !matchesServicePrincipal(stmt.Principals, podIdentitySvc) {
			continue
		}
		if !policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, "sts:AssumeRole") {
			continue
		}

		// Optional aws:SourceAccount check if specified on trust policy.
		if accountID != "" {
			if acctOK, _ := checkConditionKey(stmt.Conditions, "aws:SourceAccount", accountID); !acctOK {
				continue
			}
		}

		var flags []TrustFlag
		if !policy.MatchesStatementAction(stmt.Actions, stmt.NotActions, "sts:TagSession") {
			flags = append(flags, TrustFlagMissingTagSession)
		}
		if !hasConditionKey(stmt.Conditions, "aws:SourceAccount") && !hasConditionKey(stmt.Conditions, "aws:SourceArn") {
			flags = append(flags, TrustFlagMissingSourceGuard)
		}

		conds := policy.FormatConditions(stmt.Conditions)
		return &IdentityLink{
			ServiceAccount: sa,
			Role:           role,
			Mechanism:      MechanismEKSPodIdentity,
			AccessStatus:   models.AccessEffectivePotential,
			Conditions:     conds,
			TrustFlags:     flags,
			Explanation:    fmt.Sprintf("ServiceAccount %s/%s can assume IAM Role %s via EKS Pod Identity association %s", sa.Namespace, sa.Name, role.Name, assoc.AssociationID),
			Evidence: []models.Evidence{
				{
					Source:  "EKS PodIdentityAssociation",
					Subject: assoc.AssociationID,
					Detail:  fmt.Sprintf("Cluster %s: %s/%s -> %s", assoc.ClusterName, assoc.Namespace, assoc.ServiceAccount, assoc.RoleARN),
				},
				{
					Source:  "IAMRole TrustPolicy",
					Subject: role.ARN,
					Detail:  fmt.Sprintf("Allows Service %s (%s)", podIdentitySvc, strings.Join(stmt.Actions, ",")),
				},
			},
		}, nil
	}

	return nil, &MisconfiguredLink{
		ServiceAccount: sa,
		TargetRoleARN:  assoc.RoleARN,
		Mechanism:      MechanismEKSPodIdentity,
		Reason:         fmt.Sprintf("EKS Pod Identity association %s references %s, but role trust policy does not allow %s", assoc.AssociationID, role.Name, podIdentitySvc),
		Evidence: []models.Evidence{{
			Source:  "EKS PodIdentityAssociation",
			Subject: assoc.AssociationID,
			Detail:  fmt.Sprintf("%s/%s -> %s", assoc.Namespace, assoc.ServiceAccount, assoc.RoleARN),
		}},
	}
}

func resolveClusterOIDC(env *models.EnvironmentSnapshot) string {
	if env.Kubernetes.OIDCIssuerURL != "" {
		return env.Kubernetes.OIDCIssuerURL
	}
	for _, cl := range env.AWS.EKSClusters {
		if cl.Name == env.Kubernetes.ClusterName && sameRegion(env.Kubernetes.Region, cl.Region) && cl.OIDCIssuerURL != "" {
			return cl.OIDCIssuerURL
		}
	}
	if len(env.AWS.EKSClusters) == 1 {
		return env.AWS.EKSClusters[0].OIDCIssuerURL
	}
	return ""
}

// sameRegion treats an unknown region on either side as a match, so older snapshots still correlate.
func sameRegion(a, b string) bool {
	return a == "" || b == "" || a == b
}

func normalizeOIDCURL(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.TrimSuffix(s, "/")
}

func matchesFederatedPrincipal(p models.PrincipalMap, oidcARN string) bool {
	if vals, ok := p["Federated"]; ok {
		return policy.MatchAny(vals, oidcARN, true)
	}
	if vals, ok := p["*"]; ok {
		return policy.MatchAny(vals, "*", true)
	}
	return false
}

func matchesServicePrincipal(p models.PrincipalMap, service string) bool {
	if vals, ok := p["Service"]; ok {
		return policy.MatchAny(vals, service, false)
	}
	if vals, ok := p["*"]; ok {
		return policy.MatchAny(vals, "*", true)
	}
	return false
}

func checkConditionKey(conds models.ConditionMap, key, expected string) (ok bool, present bool) {
	for op, kv := range conds {
		vals, found := lookupCaseInsensitiveKey(kv, key)
		if !found {
			continue
		}
		switch {
		case strings.HasPrefix(op, "StringEquals"):
			for _, v := range vals {
				if v == expected {
					return true, true
				}
			}
			return false, true
		case strings.HasPrefix(op, "StringLike"):
			if policy.MatchAny(vals, expected, true) {
				return true, true
			}
			return false, true
		default:
			// Unhandled condition operator: treat conservatively as potentially matching.
			return true, true
		}
	}
	return true, false
}

func checkIRSASubject(conds models.ConditionMap, subKey, expectedSub string) (ok bool, present bool, isWildcard bool) {
	for op, kv := range conds {
		vals, found := lookupCaseInsensitiveKey(kv, subKey)
		if !found {
			continue
		}
		for _, v := range vals {
			if strings.ContainsAny(v, "*?") {
				isWildcard = true
			}
		}
		if strings.HasPrefix(op, "StringEquals") {
			for _, v := range vals {
				if v == expectedSub {
					return true, true, false
				}
			}
			return false, true, isWildcard
		}
		if strings.HasPrefix(op, "StringLike") {
			if policy.MatchAny(vals, expectedSub, true) {
				return true, true, isWildcard
			}
			return false, true, isWildcard
		}
		return true, true, isWildcard
	}
	return true, false, false
}

func hasConditionKey(conds models.ConditionMap, key string) bool {
	for _, kv := range conds {
		if _, found := lookupCaseInsensitiveKey(kv, key); found {
			return true
		}
	}
	return false
}

func lookupCaseInsensitiveKey(kv map[string][]string, target string) ([]string, bool) {
	if vals, ok := kv[target]; ok {
		return vals, true
	}
	for k, v := range kv {
		if strings.EqualFold(k, target) {
			return v, true
		}
	}
	return nil, false
}

func saKey(ns, name string) string {
	return ns + "/" + name
}
