package graph

import (
	"context"
	"testing"

	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/pkg/models"
)

func TestBuildAndFindAttackPaths(t *testing.T) {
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
				InlinePolicies: []models.IAMPolicy{{
					Name:     "read-db-secret",
					IsInline: true,
					Document: models.PolicyDocument{
						Statements: models.StatementList{{
							Effect:    "Allow",
							Actions:   models.StringOrSlice{"secretsmanager:GetSecretValue"},
							Resources: models.StringOrSlice{"arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-*"},
						}},
					},
				}},
			}},
			Resources: []models.AWSResource{{
				ARN:  "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-AbCdEf",
				Type: models.ResourceSecretsManagerSecret,
				Name: "prod-db",
			}},
		},
		Kubernetes: models.KubeSnapshot{
			ClusterName:   "prod-eks",
			OIDCIssuerURL: "https://" + oidcURL,
			Workloads: []models.Workload{{
				ID:                 "k8s:prod-eks:ns/prod:deployment/payments-api",
				Kind:               models.WorkloadDeployment,
				Namespace:          "prod",
				Name:               "payments-api",
				ServiceAccountName: "payments-sa",
			}},
			ServiceAccounts: []models.ServiceAccount{{
				ID:          "k8s:prod-eks:ns/prod:sa/payments-sa",
				Namespace:   "prod",
				Name:        "payments-sa",
				Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/payments-role"},
			}},
		},
	}

	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	paths := FindAttackPaths(g, 8)
	if len(paths) != 1 {
		t.Fatalf("expected 1 attack path, got %d", len(paths))
	}
	if len(paths[0].Edges) != 3 {
		t.Fatalf("expected 3 hops (RUNS_AS -> ASSUMES_ROLE -> CAN_ACCESS), got %d", len(paths[0].Edges))
	}

	cy := ToCytoscape(g)
	if len(cy.Elements.Nodes) != 5 {
		t.Errorf("expected 5 nodes (Workload, SA, IAMRole, IAMPolicy, Secret), got %d", len(cy.Elements.Nodes))
	}
	if len(cy.Elements.Edges) != 4 {
		t.Errorf("expected 4 edges (RUNS_AS, ASSUMES_ROLE, HAS_POLICY, CAN_ACCESS), got %d", len(cy.Elements.Edges))
	}
	for _, e := range cy.Elements.Edges {
		if e.Data["type"] != string(models.EdgeAssumesRole) {
			continue
		}
		if ev, ok := e.Data["evidence"].([]models.Evidence); !ok || len(ev) == 0 {
			t.Errorf("expected ASSUMES_ROLE edge to export its evidence, got %v", e.Data["evidence"])
		}
	}
}
