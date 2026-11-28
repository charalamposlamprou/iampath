package models

// KubeSnapshot captures read-only Kubernetes cluster topology, workloads, identities, and RBAC metadata.
type KubeSnapshot struct {
	ClusterName     string           `json:"clusterName"`
	Region          string           `json:"region,omitempty"`
	AccountID       string           `json:"accountId,omitempty"`
	OIDCIssuerURL   string           `json:"oidcIssuerUrl,omitempty"`
	Namespaces      []Namespace      `json:"namespaces"`
	Workloads       []Workload       `json:"workloads"`
	ServiceAccounts []ServiceAccount `json:"serviceAccounts"`
	Roles           []RBACRole       `json:"roles,omitempty"`
	Bindings        []RBACBinding    `json:"bindings,omitempty"`
}

// Namespace represents a Kubernetes namespace.
type Namespace struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// WorkloadKind identifies supported Kubernetes workload types.
type WorkloadKind string

const (
	WorkloadDeployment  WorkloadKind = "Deployment"
	WorkloadStatefulSet WorkloadKind = "StatefulSet"
	WorkloadDaemonSet   WorkloadKind = "DaemonSet"
	WorkloadPod         WorkloadKind = "Pod"
	WorkloadJob         WorkloadKind = "Job"
)

// Workload represents a Kubernetes compute workload that runs under a ServiceAccount.
type Workload struct {
	ID                   string            `json:"id"`
	Kind                 WorkloadKind      `json:"kind"`
	Namespace            string            `json:"namespace"`
	Name                 string            `json:"name"`
	ServiceAccountName   string            `json:"serviceAccountName"`
	AutomountSAToken     *bool             `json:"automountServiceAccountToken,omitempty"`
	Labels               map[string]string `json:"labels,omitempty"`
	HostNetwork          bool              `json:"hostNetwork,omitempty"`
	PrivilegedContainers bool              `json:"privilegedContainers,omitempty"`
	OwnerReferences      []string          `json:"ownerReferences,omitempty"`
}

// ServiceAccount represents a Kubernetes ServiceAccount and its AWS identity annotations.
type ServiceAccount struct {
	ID               string            `json:"id"`
	Namespace        string            `json:"namespace"`
	Name             string            `json:"name"`
	Annotations      map[string]string `json:"annotations,omitempty"`
	AutomountSAToken *bool             `json:"automountServiceAccountToken,omitempty"`
}

// PolicyRule mirrors a Kubernetes RBAC rule without referencing client-go types.
type PolicyRule struct {
	APIGroups     []string `json:"apiGroups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	ResourceNames []string `json:"resourceNames,omitempty"`
	Verbs         []string `json:"verbs"`
}

// RBACRole represents a Kubernetes Role or ClusterRole.
type RBACRole struct {
	ID        string       `json:"id"`
	Kind      string       `json:"kind"` // "Role" | "ClusterRole"
	Namespace string       `json:"namespace,omitempty"`
	Name      string       `json:"name"`
	Rules     []PolicyRule `json:"rules"`
}

// RBACSubject represents the target identity of a RoleBinding or ClusterRoleBinding.
type RBACSubject struct {
	Kind      string `json:"kind"` // "ServiceAccount" | "User" | "Group"
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// RBACBinding represents a Kubernetes RoleBinding or ClusterRoleBinding.
type RBACBinding struct {
	ID        string        `json:"id"`
	Kind      string        `json:"kind"` // "RoleBinding" | "ClusterRoleBinding"
	Namespace string        `json:"namespace,omitempty"`
	Name      string        `json:"name"`
	RoleKind  string        `json:"roleKind"`
	RoleName  string        `json:"roleName"`
	Subjects  []RBACSubject `json:"subjects"`
}
