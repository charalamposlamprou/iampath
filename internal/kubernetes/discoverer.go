package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iampath/iampath/pkg/models"
)

// DiscoverOptions configures read-only Kubernetes discovery.
type DiscoverOptions struct {
	Kubeconfig  string
	Context     string
	Namespaces  []string
	ClusterName string
}

// DiscoverResult contains the discovered Kubernetes snapshot and any non-fatal permission warnings.
type DiscoverResult struct {
	Snapshot models.KubeSnapshot
	Warnings []models.AnalysisWarning
}

// Discoverer collects read-only Kubernetes workloads, ServiceAccounts, and RBAC metadata.
type Discoverer interface {
	Discover(ctx context.Context, opts DiscoverOptions) (*DiscoverResult, error)
}

// ClientDiscoverer implements Discoverer backed by a client-go kubernetes.Interface.
type ClientDiscoverer struct {
	client      k8s.Interface
	clusterName string
	region      string // from an EKS cluster ARN in the kubeconfig context, when present
	accountID   string
	logger      *slog.Logger
}

// NewClientDiscoverer wraps an existing kubernetes.Interface (including fake.Clientset in tests).
func NewClientDiscoverer(client k8s.Interface, clusterName string, logger *slog.Logger) *ClientDiscoverer {
	if logger == nil {
		logger = slog.Default()
	}
	return &ClientDiscoverer{
		client:      client,
		clusterName: clusterName,
		logger:      logger,
	}
}

// NewDiscovererFromConfig creates a read-only ClientDiscoverer using kubeconfig or in-cluster configuration.
func NewDiscovererFromConfig(kubeconfigPath, contextName string, logger *slog.Logger) (*ClientDiscoverer, error) {
	restCfg, clusterRef, err := loadRESTConfig(kubeconfigPath, contextName)
	if err != nil {
		return nil, err
	}
	client, err := k8s.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	d := NewClientDiscoverer(client, shortClusterName(clusterRef), logger)
	d.region, d.accountID = eksRegionAndAccount(clusterRef)
	return d, nil
}

// eksRegionAndAccount extracts region and account from an EKS cluster ARN
// (arn:aws:eks:<region>:<account>:cluster/<name>), as written by aws eks update-kubeconfig.
func eksRegionAndAccount(clusterRef string) (region, account string) {
	parts := strings.SplitN(clusterRef, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && parts[2] == "eks" && strings.HasPrefix(parts[5], "cluster/") {
		return parts[3], parts[4]
	}
	return "", ""
}

func loadRESTConfig(kubeconfigPath, contextName string) (*rest.Config, string, error) {
	if kubeconfigPath == "" && contextName == "" {
		if inCluster, err := rest.InClusterConfig(); err == nil {
			return inCluster, "in-cluster", nil
		}
	}

	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfigPath != "" {
		loadingRules.ExplicitPath = kubeconfigPath
	}
	overrides := &clientcmd.ConfigOverrides{}
	if contextName != "" {
		overrides.CurrentContext = contextName
	}

	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides)
	rawCfg, err := cc.RawConfig()
	if err != nil {
		return nil, "", fmt.Errorf("load kubeconfig: %w", err)
	}
	restCfg, err := cc.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("build kubernetes REST config: %w", err)
	}

	ctxName := contextName
	if ctxName == "" {
		ctxName = rawCfg.CurrentContext
	}
	clusterRef := ctxName
	if ctxObj, ok := rawCfg.Contexts[ctxName]; ok && ctxObj.Cluster != "" {
		clusterRef = ctxObj.Cluster
	}
	if clusterRef == "" {
		clusterRef = "default"
	}
	return restCfg, clusterRef, nil
}

// Discover performs strictly read-only collection of Namespaces, Workloads, ServiceAccounts, and RBAC.
// It never reads Kubernetes Secrets or ConfigMaps and never executes commands inside Pods.
func (d *ClientDiscoverer) Discover(ctx context.Context, opts DiscoverOptions) (*DiscoverResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.client == nil {
		return nil, fmt.Errorf("kubernetes client must not be nil")
	}

	clusterName := opts.ClusterName
	if clusterName == "" {
		clusterName = d.clusterName
	}
	if clusterName == "" {
		clusterName = "default"
	}

	snap := models.KubeSnapshot{
		ClusterName: clusterName,
		Region:      d.region,
		AccountID:   d.accountID,
	}
	var warnings []models.AnalysisWarning

	// Best-effort OIDC issuer lookup (read-only well-known endpoint).
	if issuer := d.discoverOIDCIssuer(ctx); issuer != "" {
		snap.OIDCIssuerURL = issuer
	}

	targetNamespaces, nsModels, nsWarnings, err := d.resolveNamespaces(ctx, opts.Namespaces)
	if err != nil {
		return nil, err
	}
	snap.Namespaces = nsModels
	warnings = append(warnings, nsWarnings...)

	for _, ns := range targetNamespaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// ServiceAccounts
		saList, err := d.client.CoreV1().ServiceAccounts(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.serviceaccounts", ns, err))
			} else {
				return nil, fmt.Errorf("list serviceaccounts in %q: %w", ns, err)
			}
		} else {
			for _, sa := range saList.Items {
				snap.ServiceAccounts = append(snap.ServiceAccounts, toServiceAccountModel(clusterName, sa))
			}
		}

		// Deployments
		depList, err := d.client.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.deployments", ns, err))
			} else {
				return nil, fmt.Errorf("list deployments in %q: %w", ns, err)
			}
		} else {
			for _, dep := range depList.Items {
				snap.Workloads = append(snap.Workloads, deploymentToWorkload(clusterName, dep))
			}
		}

		// StatefulSets
		stsList, err := d.client.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.statefulsets", ns, err))
			} else {
				return nil, fmt.Errorf("list statefulsets in %q: %w", ns, err)
			}
		} else {
			for _, sts := range stsList.Items {
				snap.Workloads = append(snap.Workloads, statefulSetToWorkload(clusterName, sts))
			}
		}

		// DaemonSets
		dsList, err := d.client.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.daemonsets", ns, err))
			} else {
				return nil, fmt.Errorf("list daemonsets in %q: %w", ns, err)
			}
		} else {
			for _, ds := range dsList.Items {
				snap.Workloads = append(snap.Workloads, daemonSetToWorkload(clusterName, ds))
			}
		}

		// Standalone Pods (skip pods owned by ReplicaSet/StatefulSet/DaemonSet/Job to avoid duplication).
		podList, err := d.client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.pods", ns, err))
			} else {
				return nil, fmt.Errorf("list pods in %q: %w", ns, err)
			}
		} else {
			for _, pod := range podList.Items {
				if isOwnedPod(pod) {
					continue
				}
				snap.Workloads = append(snap.Workloads, podToWorkload(clusterName, pod))
			}
		}

		// Namespace Roles
		roleList, err := d.client.RbacV1().Roles(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.roles", ns, err))
			} else {
				return nil, fmt.Errorf("list roles in %q: %w", ns, err)
			}
		} else {
			for _, r := range roleList.Items {
				snap.Roles = append(snap.Roles, roleToModel(clusterName, r))
			}
		}

		// Namespace RoleBindings
		rbList, err := d.client.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			if isPermissionWarning(err) {
				warnings = append(warnings, warn("k8s.rolebindings", ns, err))
			} else {
				return nil, fmt.Errorf("list rolebindings in %q: %w", ns, err)
			}
		} else {
			for _, rb := range rbList.Items {
				snap.Bindings = append(snap.Bindings, roleBindingToModel(clusterName, rb))
			}
		}
	}

	// ClusterRoles & ClusterRoleBindings (graceful warning if cluster-wide RBAC list is forbidden).
	crList, err := d.client.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
	if err != nil {
		if isPermissionWarning(err) {
			warnings = append(warnings, warn("k8s.clusterroles", "cluster", err))
		} else {
			return nil, fmt.Errorf("list clusterroles: %w", err)
		}
	} else {
		for _, cr := range crList.Items {
			snap.Roles = append(snap.Roles, clusterRoleToModel(clusterName, cr))
		}
	}

	crbList, err := d.client.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		if isPermissionWarning(err) {
			warnings = append(warnings, warn("k8s.clusterrolebindings", "cluster", err))
		} else {
			return nil, fmt.Errorf("list clusterrolebindings: %w", err)
		}
	} else {
		for _, crb := range crbList.Items {
			snap.Bindings = append(snap.Bindings, clusterRoleBindingToModel(clusterName, crb))
		}
	}

	sortSnapshot(&snap)
	d.logger.Info("completed Kubernetes discovery",
		"cluster", clusterName,
		"namespaces", len(snap.Namespaces),
		"workloads", len(snap.Workloads),
		"serviceAccounts", len(snap.ServiceAccounts),
		"roles", len(snap.Roles),
		"bindings", len(snap.Bindings),
		"warnings", len(warnings),
	)

	return &DiscoverResult{
		Snapshot: snap,
		Warnings: warnings,
	}, nil
}

func (d *ClientDiscoverer) resolveNamespaces(ctx context.Context, requested []string) ([]string, []models.Namespace, []models.AnalysisWarning, error) {
	if len(requested) > 0 {
		seen := make(map[string]struct{}, len(requested))
		var names []string
		var nsModels []models.Namespace
		for _, raw := range requested {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
			nsModels = append(nsModels, models.Namespace{Name: name})
		}
		sort.Strings(names)
		return names, nsModels, nil, nil
	}

	list, err := d.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		if isPermissionWarning(err) {
			return []string{"default"}, []models.Namespace{{Name: "default"}}, []models.AnalysisWarning{
				warn("k8s.namespaces", "cluster", err),
			}, nil
		}
		return nil, nil, nil, fmt.Errorf("list namespaces: %w", err)
	}

	names := make([]string, 0, len(list.Items))
	nsModels := make([]models.Namespace, 0, len(list.Items))
	for _, ns := range list.Items {
		names = append(names, ns.Name)
		nsModels = append(nsModels, models.Namespace{
			Name:   ns.Name,
			Labels: copyStringMap(ns.Labels),
		})
	}
	sort.Strings(names)
	return names, nsModels, nil, nil
}

func (d *ClientDiscoverer) discoverOIDCIssuer(ctx context.Context) string {
	disc := d.client.Discovery()
	if disc == nil {
		return ""
	}
	restClient := disc.RESTClient()
	if restClient == nil {
		return ""
	}
	raw, err := restClient.Get().AbsPath("/.well-known/openid-configuration").DoRaw(ctx)
	if err != nil {
		return ""
	}
	var payload struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	return strings.TrimSpace(payload.Issuer)
}

func toServiceAccountModel(cluster string, sa corev1.ServiceAccount) models.ServiceAccount {
	return models.ServiceAccount{
		ID:               fmt.Sprintf("k8s:%s:ns/%s:sa/%s", cluster, sa.Namespace, sa.Name),
		Namespace:        sa.Namespace,
		Name:             sa.Name,
		Annotations:      copyStringMap(sa.Annotations),
		AutomountSAToken: sa.AutomountServiceAccountToken,
	}
}

func deploymentToWorkload(cluster string, d appsv1.Deployment) models.Workload {
	return podSpecToWorkload(cluster, models.WorkloadDeployment, d.Namespace, d.Name, d.Labels, d.Spec.Template.Spec)
}

func statefulSetToWorkload(cluster string, s appsv1.StatefulSet) models.Workload {
	return podSpecToWorkload(cluster, models.WorkloadStatefulSet, s.Namespace, s.Name, s.Labels, s.Spec.Template.Spec)
}

func daemonSetToWorkload(cluster string, ds appsv1.DaemonSet) models.Workload {
	return podSpecToWorkload(cluster, models.WorkloadDaemonSet, ds.Namespace, ds.Name, ds.Labels, ds.Spec.Template.Spec)
}

func podToWorkload(cluster string, p corev1.Pod) models.Workload {
	return podSpecToWorkload(cluster, models.WorkloadPod, p.Namespace, p.Name, p.Labels, p.Spec)
}

func podSpecToWorkload(cluster string, kind models.WorkloadKind, ns, name string, labels map[string]string, spec corev1.PodSpec) models.Workload {
	saName := spec.ServiceAccountName
	if saName == "" {
		saName = spec.DeprecatedServiceAccount
	}
	if saName == "" {
		saName = "default"
	}

	privileged := false
	for _, c := range append(append([]corev1.Container{}, spec.Containers...), spec.InitContainers...) {
		if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			privileged = true
			break
		}
	}

	return models.Workload{
		ID:                   fmt.Sprintf("k8s:%s:ns/%s:%s/%s", cluster, ns, strings.ToLower(string(kind)), name),
		Kind:                 kind,
		Namespace:            ns,
		Name:                 name,
		ServiceAccountName:   saName,
		AutomountSAToken:     spec.AutomountServiceAccountToken,
		Labels:               copyStringMap(labels),
		HostNetwork:          spec.HostNetwork,
		PrivilegedContainers: privileged,
	}
}

func isOwnedPod(p corev1.Pod) bool {
	for _, ref := range p.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "Node":
			return true
		}
	}
	return false
}

func roleToModel(cluster string, r rbacv1.Role) models.RBACRole {
	return models.RBACRole{
		ID:        fmt.Sprintf("k8s:%s:ns/%s:role/%s", cluster, r.Namespace, r.Name),
		Kind:      "Role",
		Namespace: r.Namespace,
		Name:      r.Name,
		Rules:     convertRules(r.Rules),
	}
}

func clusterRoleToModel(cluster string, cr rbacv1.ClusterRole) models.RBACRole {
	return models.RBACRole{
		ID:    fmt.Sprintf("k8s:%s:clusterrole/%s", cluster, cr.Name),
		Kind:  "ClusterRole",
		Name:  cr.Name,
		Rules: convertRules(cr.Rules),
	}
}

func roleBindingToModel(cluster string, rb rbacv1.RoleBinding) models.RBACBinding {
	return models.RBACBinding{
		ID:        fmt.Sprintf("k8s:%s:ns/%s:rolebinding/%s", cluster, rb.Namespace, rb.Name),
		Kind:      "RoleBinding",
		Namespace: rb.Namespace,
		Name:      rb.Name,
		RoleKind:  rb.RoleRef.Kind,
		RoleName:  rb.RoleRef.Name,
		Subjects:  convertSubjects(rb.Subjects),
	}
}

func clusterRoleBindingToModel(cluster string, crb rbacv1.ClusterRoleBinding) models.RBACBinding {
	return models.RBACBinding{
		ID:       fmt.Sprintf("k8s:%s:clusterrolebinding/%s", cluster, crb.Name),
		Kind:     "ClusterRoleBinding",
		Name:     crb.Name,
		RoleKind: crb.RoleRef.Kind,
		RoleName: crb.RoleRef.Name,
		Subjects: convertSubjects(crb.Subjects),
	}
}

func convertRules(rules []rbacv1.PolicyRule) []models.PolicyRule {
	out := make([]models.PolicyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, models.PolicyRule{
			APIGroups:     append([]string(nil), r.APIGroups...),
			Resources:     append([]string(nil), r.Resources...),
			ResourceNames: append([]string(nil), r.ResourceNames...),
			Verbs:         append([]string(nil), r.Verbs...),
		})
	}
	return out
}

func convertSubjects(subjects []rbacv1.Subject) []models.RBACSubject {
	out := make([]models.RBACSubject, 0, len(subjects))
	for _, s := range subjects {
		out = append(out, models.RBACSubject{
			Kind:      s.Kind,
			Namespace: s.Namespace,
			Name:      s.Name,
		})
	}
	return out
}

func sortSnapshot(snap *models.KubeSnapshot) {
	sort.Slice(snap.Namespaces, func(i, j int) bool { return snap.Namespaces[i].Name < snap.Namespaces[j].Name })
	sort.Slice(snap.Workloads, func(i, j int) bool { return snap.Workloads[i].ID < snap.Workloads[j].ID })
	sort.Slice(snap.ServiceAccounts, func(i, j int) bool { return snap.ServiceAccounts[i].ID < snap.ServiceAccounts[j].ID })
	sort.Slice(snap.Roles, func(i, j int) bool { return snap.Roles[i].ID < snap.Roles[j].ID })
	sort.Slice(snap.Bindings, func(i, j int) bool { return snap.Bindings[i].ID < snap.Bindings[j].ID })
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func shortClusterName(raw string) string {
	// EKS kubeconfig contexts often use full cluster ARNs like arn:aws:eks:region:acct:cluster/name.
	if idx := strings.LastIndex(raw, "/"); idx != -1 && idx+1 < len(raw) {
		return raw[idx+1:]
	}
	return raw
}

func isPermissionWarning(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err)
}

func warn(component, target string, err error) models.AnalysisWarning {
	return models.AnalysisWarning{
		Component: component,
		Target:    target,
		Message:   err.Error(),
	}
}
