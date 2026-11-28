package correlate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/iampath/iampath/pkg/models"
)

// PivotMechanism classifies how a Kubernetes RBAC permission enables pivoting to another ServiceAccount.
type PivotMechanism string

const (
	PivotTokenRequest   PivotMechanism = "SERVICEACCOUNT_TOKEN_CREATE"
	PivotReadSecrets    PivotMechanism = "SECRETS_READ"
	PivotWorkloadCreate PivotMechanism = "WORKLOAD_CREATE"
	PivotPodExec        PivotMechanism = "POD_EXEC"
)

// RBACBindingLink records a resolved ServiceAccount -> RBACRole fact edge.
type RBACBindingLink struct {
	ServiceAccount models.ServiceAccount
	Role           models.RBACRole
	Binding        models.RBACBinding
}

// RBACPivot represents an inferred lateral movement edge from one ServiceAccount to an AWS-linked ServiceAccount.
type RBACPivot struct {
	SourceSA     models.ServiceAccount
	TargetSA     models.ServiceAccount
	Role         models.RBACRole
	Binding      models.RBACBinding
	Mechanism    PivotMechanism
	AccessStatus models.AccessStatus
	Explanation  string
	Evidence     []models.Evidence
}

// ExcessiveRBACGrant flags dangerous RBAC grants (cluster-admin, wildcards, token creation, secrets read, pods/exec).
type ExcessiveRBACGrant struct {
	ServiceAccount models.ServiceAccount
	Role           models.RBACRole
	Binding        models.RBACBinding
	Scope          string // "cluster" or namespace
	Reasons        []string
	IsClusterAdmin bool
	Evidence       []models.Evidence
}

func correlateRBAC(env *models.EnvironmentSnapshot, res *CorrelationResult) {
	if len(env.Kubernetes.Bindings) == 0 || len(env.Kubernetes.Roles) == 0 {
		return
	}

	roleIndex := make(map[string]models.RBACRole, len(env.Kubernetes.Roles))
	for _, r := range env.Kubernetes.Roles {
		roleIndex[rbacRoleKey(r.Kind, r.Namespace, r.Name)] = r
	}

	// Build full SA index (declared SAs + workload-referenced SAs).
	saIndex := make(map[string]models.ServiceAccount, len(env.Kubernetes.ServiceAccounts))
	for _, sa := range env.Kubernetes.ServiceAccounts {
		saIndex[saKey(sa.Namespace, sa.Name)] = sa
	}
	workloadsBySA := make(map[string][]models.Workload)
	for _, wl := range res.WorkloadLinks {
		k := saKey(wl.ServiceAccount.Namespace, wl.ServiceAccount.Name)
		if _, ok := saIndex[k]; !ok {
			saIndex[k] = wl.ServiceAccount
		}
		workloadsBySA[k] = append(workloadsBySA[k], wl.Workload)
	}

	awsSAs := make(map[string]models.ServiceAccount, len(res.IdentityLinks))
	for _, link := range res.IdentityLinks {
		awsSAs[saKey(link.ServiceAccount.Namespace, link.ServiceAccount.Name)] = link.ServiceAccount
	}

	seenBindings := make(map[string]struct{})
	seenPivots := make(map[string]struct{})
	seenExcessive := make(map[string]struct{})

	for _, binding := range env.Kubernetes.Bindings {
		roleNS := ""
		if binding.RoleKind == "Role" {
			roleNS = binding.Namespace
		}
		role, ok := roleIndex[rbacRoleKey(binding.RoleKind, roleNS, binding.RoleName)]
		if !ok {
			continue
		}

		matchedSAs := resolveBindingServiceAccounts(binding, saIndex)
		if len(matchedSAs) == 0 {
			continue
		}

		scope := "cluster"
		if binding.Kind == "RoleBinding" {
			scope = binding.Namespace
		}

		pivotsFound, excessiveReasons, isClusterAdmin := inspectRBACRules(role, scope)

		for _, srcSA := range matchedSAs {
			bindKey := srcSA.ID + "|" + role.ID + "|" + binding.ID
			if _, dup := seenBindings[bindKey]; !dup {
				seenBindings[bindKey] = struct{}{}
				res.RBACBindings = append(res.RBACBindings, RBACBindingLink{
					ServiceAccount: srcSA,
					Role:           role,
					Binding:        binding,
				})
			}

			if len(excessiveReasons) > 0 || isClusterAdmin {
				exKey := srcSA.ID + "|" + role.ID
				if _, dup := seenExcessive[exKey]; !dup {
					seenExcessive[exKey] = struct{}{}
					res.ExcessiveRBAC = append(res.ExcessiveRBAC, ExcessiveRBACGrant{
						ServiceAccount: srcSA,
						Role:           role,
						Binding:        binding,
						Scope:          scope,
						Reasons:        excessiveReasons,
						IsClusterAdmin: isClusterAdmin,
						Evidence: []models.Evidence{
							{
								Source:  "Kubernetes RBAC Binding",
								Subject: binding.ID,
								Detail:  fmt.Sprintf("%s grants %s/%s to ServiceAccount %s/%s", binding.Kind, role.Kind, role.Name, srcSA.Namespace, srcSA.Name),
							},
							{
								Source:  "Kubernetes RBAC Role",
								Subject: role.ID,
								Detail:  strings.Join(excessiveReasons, "; "),
							},
						},
					})
				}
			}

			// Emit CAN_PIVOT_TO edges only toward target SAs that hold a validated AWS IAM Role.
			for _, p := range pivotsFound {
				for targetKey, targetSA := range awsSAs {
					if targetSA.Namespace == srcSA.Namespace && targetSA.Name == srcSA.Name {
						continue
					}
					if scope != "cluster" && targetSA.Namespace != scope {
						continue
					}

					status := p.status
					if p.mechanism == PivotPodExec {
						if len(workloadsBySA[targetKey]) > 0 {
							status = models.AccessEffectivePotential
						} else {
							status = models.AccessConditionConstrained
						}
					}

					pivKey := srcSA.ID + "|" + targetSA.ID + "|" + string(p.mechanism)
					if _, dup := seenPivots[pivKey]; dup {
						continue
					}
					seenPivots[pivKey] = struct{}{}

					res.RBACPivots = append(res.RBACPivots, RBACPivot{
						SourceSA:     srcSA,
						TargetSA:     targetSA,
						Role:         role,
						Binding:      binding,
						Mechanism:    p.mechanism,
						AccessStatus: status,
						Explanation: fmt.Sprintf("ServiceAccount %s/%s can pivot to %s/%s via %s (%s %s in %s)",
							srcSA.Namespace, srcSA.Name, targetSA.Namespace, targetSA.Name, p.mechanism, role.Kind, role.Name, binding.Name),
						Evidence: []models.Evidence{
							{
								Source:  "Kubernetes RBAC Binding",
								Subject: binding.ID,
								Detail:  fmt.Sprintf("Binds %s/%s (%s) to %s/%s", role.Kind, role.Name, scope, srcSA.Namespace, srcSA.Name),
							},
							{
								Source:  "Kubernetes RBAC Rule",
								Subject: role.ID,
								Detail:  p.detail,
							},
						},
					})
				}
			}
		}
	}

	sort.Slice(res.RBACBindings, func(i, j int) bool {
		return res.RBACBindings[i].ServiceAccount.ID+res.RBACBindings[i].Role.ID <
			res.RBACBindings[j].ServiceAccount.ID+res.RBACBindings[j].Role.ID
	})
	sort.Slice(res.RBACPivots, func(i, j int) bool {
		return res.RBACPivots[i].SourceSA.ID+res.RBACPivots[i].TargetSA.ID <
			res.RBACPivots[j].SourceSA.ID+res.RBACPivots[j].TargetSA.ID
	})
}

type rulePivotMatch struct {
	mechanism PivotMechanism
	status    models.AccessStatus
	detail    string
}

func inspectRBACRules(role models.RBACRole, scope string) ([]rulePivotMatch, []string, bool) {
	isClusterAdmin := role.Kind == "ClusterRole" && role.Name == "cluster-admin"
	var pivots []rulePivotMatch
	var reasons []string
	seenReasons := make(map[string]struct{})
	addReason := func(r string) {
		if _, ok := seenReasons[r]; !ok {
			seenReasons[r] = struct{}{}
			reasons = append(reasons, r)
		}
	}

	for _, rule := range role.Rules {
		if matchesAnyStr(rule.Verbs, "*") && matchesAnyStr(rule.Resources, "*") {
			if scope == "cluster" {
				isClusterAdmin = true
			}
			addReason(fmt.Sprintf("wildcard RBAC verbs=[*] resources=[*] (%s)", scope))
		}

		// 1. TokenRequest API: create serviceaccounts/token -> mint OIDC JWT directly.
		if matchesAPIGroup(rule.APIGroups, "") &&
			matchesResource(rule.Resources, "serviceaccounts/token") &&
			matchesVerb(rule.Verbs, "create") {
			detail := fmt.Sprintf("verbs=%v resources=%v (%s)", rule.Verbs, rule.Resources, scope)
			pivots = append(pivots, rulePivotMatch{
				mechanism: PivotTokenRequest,
				status:    models.AccessEffectivePotential,
				detail:    detail,
			})
			addReason("can create serviceaccounts/token (mint ServiceAccount OIDC tokens)")
		}

		// 2. Read Secrets -> legacy or manually created ServiceAccount token secrets.
		if matchesAPIGroup(rule.APIGroups, "") &&
			matchesResource(rule.Resources, "secrets") &&
			(matchesVerb(rule.Verbs, "get") || matchesVerb(rule.Verbs, "list") || matchesVerb(rule.Verbs, "watch")) {
			detail := fmt.Sprintf("verbs=%v resources=%v (%s)", rule.Verbs, rule.Resources, scope)
			pivots = append(pivots, rulePivotMatch{
				mechanism: PivotReadSecrets,
				status:    models.AccessConditionConstrained,
				detail:    detail,
			})
			addReason("can read Kubernetes Secrets")
		}

		// 3. Workload creation/modification -> schedule Pod as target ServiceAccount.
		if (matchesAPIGroup(rule.APIGroups, "") && matchesResource(rule.Resources, "pods") &&
			(matchesVerb(rule.Verbs, "create") || matchesVerb(rule.Verbs, "update") || matchesVerb(rule.Verbs, "patch"))) ||
			(matchesAPIGroup(rule.APIGroups, "apps") &&
				(matchesResource(rule.Resources, "deployments") || matchesResource(rule.Resources, "statefulsets") || matchesResource(rule.Resources, "daemonsets")) &&
				(matchesVerb(rule.Verbs, "create") || matchesVerb(rule.Verbs, "update") || matchesVerb(rule.Verbs, "patch"))) {
			detail := fmt.Sprintf("verbs=%v resources=%v (%s)", rule.Verbs, rule.Resources, scope)
			pivots = append(pivots, rulePivotMatch{
				mechanism: PivotWorkloadCreate,
				status:    models.AccessEffectivePotential,
				detail:    detail,
			})
			addReason("can create or modify pods/workloads specifying arbitrary ServiceAccounts")
		}

		// 4. pods/exec or pods/attach -> hijack running Pod credentials / IMDS / Pod Identity agent.
		if matchesAPIGroup(rule.APIGroups, "") &&
			(matchesResource(rule.Resources, "pods/exec") || matchesResource(rule.Resources, "pods/attach")) &&
			matchesVerb(rule.Verbs, "create") {
			detail := fmt.Sprintf("verbs=%v resources=%v (%s)", rule.Verbs, rule.Resources, scope)
			pivots = append(pivots, rulePivotMatch{
				mechanism: PivotPodExec,
				status:    models.AccessConditionConstrained,
				detail:    detail,
			})
			addReason("can exec/attach into Pods")
		}

		// 5. RBAC privilege escalation verbs (bind/escalate/impersonate).
		if matchesVerb(rule.Verbs, "impersonate") || matchesVerb(rule.Verbs, "bind") || matchesVerb(rule.Verbs, "escalate") {
			addReason(fmt.Sprintf("privileged RBAC escalation verbs=%v on resources=%v", rule.Verbs, rule.Resources))
		}
	}

	sort.Strings(reasons)
	return pivots, reasons, isClusterAdmin
}

func resolveBindingServiceAccounts(binding models.RBACBinding, saIndex map[string]models.ServiceAccount) []models.ServiceAccount {
	seen := make(map[string]struct{})
	var out []models.ServiceAccount
	add := func(sa models.ServiceAccount) {
		k := saKey(sa.Namespace, sa.Name)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, sa)
	}

	for _, subj := range binding.Subjects {
		switch subj.Kind {
		case "ServiceAccount":
			ns := subj.Namespace
			if ns == "" && binding.Kind == "RoleBinding" {
				ns = binding.Namespace
			}
			if sa, ok := saIndex[saKey(ns, subj.Name)]; ok {
				add(sa)
			}
		case "Group":
			if subj.Name == "system:serviceaccounts" || subj.Name == "system:authenticated" {
				for _, sa := range saIndex {
					add(sa)
				}
			} else if strings.HasPrefix(subj.Name, "system:serviceaccounts:") {
				ns := strings.TrimPrefix(subj.Name, "system:serviceaccounts:")
				for _, sa := range saIndex {
					if sa.Namespace == ns {
						add(sa)
					}
				}
			}
		}
	}
	return out
}

func rbacRoleKey(kind, ns, name string) string {
	return kind + "|" + ns + "|" + name
}

func matchesAPIGroup(groups []string, target string) bool {
	return matchesAnyStr(groups, "*") || matchesAnyStr(groups, target)
}

func matchesResource(resources []string, target string) bool {
	return matchesAnyStr(resources, "*") || matchesAnyStr(resources, target)
}

func matchesVerb(verbs []string, target string) bool {
	return matchesAnyStr(verbs, "*") || matchesAnyStr(verbs, target)
}

func matchesAnyStr(items []string, target string) bool {
	for _, it := range items {
		if strings.EqualFold(it, target) {
			return true
		}
	}
	return false
}
