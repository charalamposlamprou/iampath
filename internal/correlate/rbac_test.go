package correlate

import (
	"context"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestCorrelateRBACPivotsAndExcessiveGrants(t *testing.T) {
	t.Parallel()

	oidcURL := "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
	oidcARN := "arn:aws:iam::123456789012:oidc-provider/" + oidcURL

	env := &models.EnvironmentSnapshot{
		SchemaVersion: models.SchemaVersion,
		Source:        models.SourceFixture,
		AWS: models.AWSSnapshot{
			AccountID:     "123456789012",
			Partition:     "aws",
			OIDCProviders: []models.OIDCProvider{{ARN: oidcARN, URL: oidcURL}},
			IAMRoles: []models.IAMRole{{
				ARN:  "arn:aws:iam::123456789012:role/payments-role",
				Name: "payments-role",
				AssumeRolePolicy: models.PolicyDocument{
					Statements: models.StatementList{{
						Effect:     "Allow",
						Principals: models.PrincipalMap{"Federated": {oidcARN}},
						Actions:    models.StringOrSlice{"sts:AssumeRoleWithWebIdentity"},
						Conditions: models.ConditionMap{
							"StringEquals": {
								oidcURL + ":aud": {"sts.amazonaws.com"},
								oidcURL + ":sub": {"system:serviceaccount:prod:payments-sa"},
							},
						},
					}},
				},
			}},
		},
		Kubernetes: models.KubeSnapshot{
			ClusterName:   "prod-eks",
			OIDCIssuerURL: "https://" + oidcURL,
			Workloads: []models.Workload{
				{
					ID:                 "k8s:prod-eks:ns/prod:deployment/frontend",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "frontend",
					ServiceAccountName: "frontend-sa",
				},
				{
					ID:                 "k8s:prod-eks:ns/prod:deployment/payments-api",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "payments-api",
					ServiceAccountName: "payments-sa",
				},
			},
			ServiceAccounts: []models.ServiceAccount{
				{
					ID:        "k8s:prod-eks:ns/prod:sa/frontend-sa",
					Namespace: "prod",
					Name:      "frontend-sa",
				},
				{
					ID:          "k8s:prod-eks:ns/prod:sa/payments-sa",
					Namespace:   "prod",
					Name:        "payments-sa",
					Annotations: map[string]string{irsaRoleAnnotation: "arn:aws:iam::123456789012:role/payments-role"},
				},
			},
			Roles: []models.RBACRole{{
				ID:        "k8s:prod-eks:ns/prod:role/token-minter",
				Kind:      "Role",
				Namespace: "prod",
				Name:      "token-minter",
				Rules: []models.PolicyRule{{
					APIGroups: []string{""},
					Resources: []string{"serviceaccounts/token"},
					Verbs:     []string{"create"},
				}},
			}},
			Bindings: []models.RBACBinding{{
				ID:        "k8s:prod-eks:ns/prod:rolebinding/frontend-token-minter",
				Kind:      "RoleBinding",
				Namespace: "prod",
				Name:      "frontend-token-minter",
				RoleKind:  "Role",
				RoleName:  "token-minter",
				Subjects:  []models.RBACSubject{{Kind: "ServiceAccount", Namespace: "prod", Name: "frontend-sa"}},
			}},
		},
	}

	res, err := NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	if len(res.RBACBindings) != 1 {
		t.Fatalf("expected 1 RBAC binding link, got %d", len(res.RBACBindings))
	}
	if len(res.RBACPivots) != 1 {
		t.Fatalf("expected 1 RBAC pivot (frontend-sa -> payments-sa), got %d", len(res.RBACPivots))
	}
	if res.RBACPivots[0].Mechanism != PivotTokenRequest || res.RBACPivots[0].TargetSA.Name != "payments-sa" {
		t.Errorf("unexpected RBAC pivot: %+v", res.RBACPivots[0])
	}
	if len(res.ExcessiveRBAC) != 1 {
		t.Errorf("expected 1 excessive RBAC grant, got %d", len(res.ExcessiveRBAC))
	}
}
