package kubernetes

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestClientDiscovererReadOnlyAndDiscovery(t *testing.T) {
	t.Parallel()

	boolTrue := true
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		&corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "payments-sa",
				Namespace:   "prod",
				Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/payments"},
			},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "payments-api", Namespace: "prod"},
			Spec: appsv1.DeploymentSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						ServiceAccountName: "payments-sa",
						Containers: []corev1.Container{{
							Name:            "api",
							SecurityContext: &corev1.SecurityContext{Privileged: &boolTrue},
						}},
					},
				},
			},
		},
		// Pod owned by ReplicaSet should be skipped to avoid duplicating Deployment workload.
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "payments-api-xyz",
				Namespace:       "prod",
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "payments-api-rs"}},
			},
			Spec: corev1.PodSpec{ServiceAccountName: "payments-sa"},
		},
		// Standalone Pod without owner must be preserved.
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "debug-pod", Namespace: "prod"},
			Spec:       corev1.PodSpec{ServiceAccountName: "default"},
		},
		&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "token-minter", Namespace: "prod"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{""},
				Resources: []string{"serviceaccounts/token"},
				Verbs:     []string{"create"},
			}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-debug-mint", Namespace: "prod"},
			RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "token-minter"},
			Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "default", Namespace: "prod"}},
		},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: "cluster-admin"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
		},
	)

	// Security invariant guard: fail immediately if Secrets, ConfigMaps, or mutating verbs are ever called.
	cs.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		verb := action.GetVerb()
		res := action.GetResource().Resource
		if verb != "get" && verb != "list" {
			return true, nil, fmt.Errorf("security violation: non-read-only verb %q on %q", verb, res)
		}
		if res == "secrets" || res == "configmaps" {
			return true, nil, fmt.Errorf("security violation: forbidden sensitive resource %q accessed", res)
		}
		return false, nil, nil
	})

	disc := NewClientDiscoverer(cs, "prod-eks", nil)
	res, err := disc.Discover(context.Background(), DiscoverOptions{Namespaces: []string{"prod"}})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	if len(res.Snapshot.Namespaces) != 1 || res.Snapshot.Namespaces[0].Name != "prod" {
		t.Errorf("unexpected namespaces: %+v", res.Snapshot.Namespaces)
	}
	if len(res.Snapshot.Workloads) != 2 {
		t.Fatalf("expected 2 workloads (Deployment + standalone Pod), got %d: %+v", len(res.Snapshot.Workloads), res.Snapshot.Workloads)
	}

	var foundDep, foundPod bool
	for _, w := range res.Snapshot.Workloads {
		if w.Kind == models.WorkloadDeployment && w.Name == "payments-api" && w.PrivilegedContainers {
			foundDep = true
		}
		if w.Kind == models.WorkloadPod && w.Name == "debug-pod" {
			foundPod = true
		}
	}
	if !foundDep || !foundPod {
		t.Errorf("expected both Deployment and standalone Pod, got %+v", res.Snapshot.Workloads)
	}
	if len(res.Snapshot.Roles) != 2 || len(res.Snapshot.Bindings) != 1 {
		t.Errorf("unexpected RBAC counts: roles=%d bindings=%d", len(res.Snapshot.Roles), len(res.Snapshot.Bindings))
	}
}

func TestClientDiscovererHandlesForbiddenClusterRolesGracefully(t *testing.T) {
	t.Parallel()

	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod"}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "app-sa", Namespace: "prod"}},
	)
	cs.PrependReactor("list", "clusterroles", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "clusterroles"}, "", fmt.Errorf("forbidden"))
	})

	disc := NewClientDiscoverer(cs, "prod-eks", nil)
	res, err := disc.Discover(context.Background(), DiscoverOptions{})
	if err != nil {
		t.Fatalf("expected graceful degradation on Forbidden clusterroles, got err: %v", err)
	}
	if len(res.Warnings) != 1 || res.Warnings[0].Component != "k8s.clusterroles" {
		t.Errorf("expected warning for k8s.clusterroles, got %+v", res.Warnings)
	}
}

func TestNewDiscovererFromConfigReadsEKSRegion(t *testing.T) {
	t.Parallel()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	content := `apiVersion: v1
kind: Config
clusters:
- name: arn:aws:eks:eu-west-1:123456789012:cluster/prod
  cluster:
    server: https://example.eks.amazonaws.com
contexts:
- name: prod-eu
  context:
    cluster: arn:aws:eks:eu-west-1:123456789012:cluster/prod
    user: someone
- name: other
  context:
    cluster: arn:aws:eks:us-east-1:123456789012:cluster/staging
    user: someone
current-context: other
users:
- name: someone
  user:
    token: not-used
`
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}

	d, err := NewDiscovererFromConfig(kubeconfig, "prod-eu", nil)
	if err != nil {
		t.Fatalf("NewDiscovererFromConfig: %v", err)
	}
	if d.clusterName != "prod" || d.region != "eu-west-1" || d.accountID != "123456789012" {
		t.Errorf("expected prod in eu-west-1/123456789012, got %q %q %q", d.clusterName, d.region, d.accountID)
	}
}
