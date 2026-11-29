package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/snapshot"
	"github.com/iampath/iampath/pkg/models"
)

func TestAnalyzeEndToEndScenarios(t *testing.T) {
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
			PodIdentityAssociations: []models.PodIdentityAssociation{{
				AssociationID:  "a-podid-1",
				ClusterName:    "eks-prod",
				Namespace:      "data",
				ServiceAccount: "analytics-sa",
				RoleARN:        "arn:aws:iam::123456789012:role/analytics-s3-role",
			}},
			IAMRoles: []models.IAMRole{
				{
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
				},
				{
					ARN:  "arn:aws:iam::123456789012:role/analytics-s3-role",
					Name: "analytics-s3-role",
					AssumeRolePolicy: models.PolicyDocument{
						Statements: models.StatementList{{
							Effect:     "Allow",
							Principals: models.PrincipalMap{"Service": {"pods.eks.amazonaws.com"}},
							Actions:    models.StringOrSlice{"sts:AssumeRole", "sts:TagSession"},
						}},
					},
					InlinePolicies: []models.IAMPolicy{{
						Name:     "wildcard-s3",
						IsInline: true,
						Document: models.PolicyDocument{
							Statements: models.StatementList{{
								Effect:    "Allow",
								Actions:   models.StringOrSlice{"s3:*"},
								Resources: models.StringOrSlice{"*"},
							}},
						},
					}},
				},
				{
					ARN:  "arn:aws:iam::123456789012:role/denied-role",
					Name: "denied-role",
					AssumeRolePolicy: models.PolicyDocument{
						Statements: models.StatementList{{
							Effect:     "Allow",
							Principals: models.PrincipalMap{"Federated": {oidcARN}},
							Actions:    models.StringOrSlice{"sts:AssumeRoleWithWebIdentity"},
							Conditions: models.ConditionMap{
								"StringEquals": {
									oidcURL + ":aud": {"sts.amazonaws.com"},
									oidcURL + ":sub": {"system:serviceaccount:prod:denied-sa"},
								},
							},
						}},
					},
					InlinePolicies: []models.IAMPolicy{
						{
							Name:     "allow-all-secrets",
							IsInline: true,
							Document: models.PolicyDocument{
								Statements: models.StatementList{{
									Effect:    "Allow",
									Actions:   models.StringOrSlice{"secretsmanager:GetSecretValue"},
									Resources: models.StringOrSlice{"*"},
								}},
							},
						},
						{
							Name:     "explicit-deny-secrets",
							IsInline: true,
							Document: models.PolicyDocument{
								Statements: models.StatementList{{
									Effect:    "Deny",
									Actions:   models.StringOrSlice{"secretsmanager:*"},
									Resources: models.StringOrSlice{"*"},
								}},
							},
						},
					},
				},
			},
			Resources: []models.AWSResource{
				{
					ARN:  "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-AbCdEf",
					Type: models.ResourceSecretsManagerSecret,
					Name: "prod-db",
				},
			},
		},
		Kubernetes: models.KubeSnapshot{
			ClusterName:   "eks-prod",
			OIDCIssuerURL: "https://" + oidcURL,
			Workloads: []models.Workload{
				{
					ID:                 "k8s:eks-prod:ns/prod:deployment/payments-api",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "payments-api",
					ServiceAccountName: "payments-sa",
				},
				{
					ID:                 "k8s:eks-prod:ns/data:statefulset/analytics-worker",
					Kind:               models.WorkloadStatefulSet,
					Namespace:          "data",
					Name:               "analytics-worker",
					ServiceAccountName: "analytics-sa",
				},
				{
					ID:                 "k8s:eks-prod:ns/prod:deployment/denied-app",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "denied-app",
					ServiceAccountName: "denied-sa",
				},
			},
			ServiceAccounts: []models.ServiceAccount{
				{
					ID:          "k8s:eks-prod:ns/prod:sa/payments-sa",
					Namespace:   "prod",
					Name:        "payments-sa",
					Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/payments-role"},
				},
				{
					ID:        "k8s:eks-prod:ns/data:sa/analytics-sa",
					Namespace: "data",
					Name:      "analytics-sa",
				},
				{
					ID:          "k8s:eks-prod:ns/prod:sa/denied-sa",
					Namespace:   "prod",
					Name:        "denied-sa",
					Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/denied-role"},
				},
			},
		},
	}

	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := graph.NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	report, err := NewAnalyzer().Analyze(context.Background(), g, env, corr)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	var hasCriticalSecret, hasPodIDWildcard, hasPodIDTrustFlag, hasDeniedFalsePositive bool
	for _, f := range report.Findings {
		if f.RuleID == "IAMPATH-001" && f.Severity == models.SeverityCritical && f.AffectedResource.Name == "prod-db" {
			hasCriticalSecret = true
		}
		if f.RuleID == "IAMPATH-002" && f.AffectedResource.Type == models.NodeWildcardResource {
			hasPodIDWildcard = true
		}
		if f.RuleID == "IAMPATH-003" && f.AffectedResource.Name == "analytics-s3-role" {
			hasPodIDTrustFlag = true
		}
		if len(f.AttackPath) > 0 && f.AttackPath[0].FromNodeID == "k8s:eks-prod:ns/prod:deployment/denied-app" {
			hasDeniedFalsePositive = true
		}
	}

	if !hasCriticalSecret {
		t.Error("expected CRITICAL IAMPATH-001 finding for payments-api -> prod-db secret")
	}
	if !hasPodIDWildcard {
		t.Error("expected IAMPATH-002 finding for analytics-worker wildcard S3 permissions")
	}
	if !hasPodIDTrustFlag {
		t.Error("expected IAMPATH-003 finding for analytics-s3-role missing Pod Identity source guard")
	}
	if hasDeniedFalsePositive {
		t.Error("did not expect active attack-path finding for denied-app (Explicit Deny must block)")
	}
}

func TestAnalyzeRBACLateralPivotToAWSSecret(t *testing.T) {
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
							Resources: models.StringOrSlice{"*"},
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
			ClusterName:   "eks-prod",
			OIDCIssuerURL: "https://" + oidcURL,
			Workloads: []models.Workload{
				{
					ID:                 "k8s:eks-prod:ns/prod:deployment/public-web",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "public-web",
					ServiceAccountName: "web-sa",
				},
				{
					ID:                 "k8s:eks-prod:ns/prod:deployment/payments-api",
					Kind:               models.WorkloadDeployment,
					Namespace:          "prod",
					Name:               "payments-api",
					ServiceAccountName: "payments-sa",
				},
			},
			ServiceAccounts: []models.ServiceAccount{
				{ID: "k8s:eks-prod:ns/prod:sa/web-sa", Namespace: "prod", Name: "web-sa"},
				{
					ID:          "k8s:eks-prod:ns/prod:sa/payments-sa",
					Namespace:   "prod",
					Name:        "payments-sa",
					Annotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/payments-role"},
				},
			},
			Roles: []models.RBACRole{{
				ID:        "k8s:eks-prod:ns/prod:role/token-minter",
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
				ID:        "k8s:eks-prod:ns/prod:rolebinding/web-mint-tokens",
				Kind:      "RoleBinding",
				Namespace: "prod",
				Name:      "web-mint-tokens",
				RoleKind:  "Role",
				RoleName:  "token-minter",
				Subjects:  []models.RBACSubject{{Kind: "ServiceAccount", Namespace: "prod", Name: "web-sa"}},
			}},
		},
	}

	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := graph.NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	report, err := NewAnalyzer().Analyze(context.Background(), g, env, corr)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	var foundPivotAttack, foundExcessiveRBAC bool
	for _, f := range report.Findings {
		if f.RuleID == "IAMPATH-001" &&
			len(f.AttackPath) == 4 &&
			f.AttackPath[0].FromNodeID == "k8s:eks-prod:ns/prod:deployment/public-web" &&
			f.AttackPath[1].EdgeType == models.EdgeCanPivotTo {
			foundPivotAttack = true
		}
		if f.RuleID == "IAMPATH-005" && f.Severity == models.SeverityHigh {
			foundExcessiveRBAC = true
		}
	}

	if !foundPivotAttack {
		t.Error("expected 4-hop attack path from public-web via CAN_PIVOT_TO to prod-db secret")
	}
	if !foundExcessiveRBAC {
		t.Error("expected HIGH IAMPATH-005 excessive RBAC finding for serviceaccounts/token create")
	}
}

func TestAnalyzeMultiHopAssumeRoleChain(t *testing.T) {
	t.Parallel()

	env, err := snapshot.NewFileStore().Load(context.Background(), "../../test/fixtures/iam-role-chain.json")
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := graph.NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	report, err := NewAnalyzer().Analyze(context.Background(), g, env, corr)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	const (
		workload  = "k8s:prod-eks:ns/prod:deployment/orders-api"
		secretARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/payments/db-AbCdEf"
	)
	wantPath := []struct {
		edge models.EdgeType
		to   string
	}{
		{models.EdgeRunsAs, "k8s:prod-eks:ns/prod:sa/orders-sa"},
		{models.EdgeAssumesRole, "arn:aws:iam::123456789012:role/orders-role"},
		{models.EdgeAssumesRole, "arn:aws:iam::123456789012:role/deploy-role"},
		{models.EdgeAssumesRole, "arn:aws:iam::123456789012:role/data-admin-role"},
		{models.EdgeCanAccess, secretARN},
	}

	var chained *models.Finding
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.RuleID == "IAMPATH-001" && f.AffectedResource.ID == secretARN {
			chained = f
		}
		if f.AffectedResource.ID == "arn:aws:s3:::prod-audit-logs" {
			t.Errorf("audit-role is not assumable by orders-role, but found finding %q", f.Title)
		}
	}
	if chained == nil {
		t.Fatal("expected IAMPATH-001 finding for orders-api reaching prod/payments/db via role chain")
	}
	if chained.Severity != models.SeverityCritical {
		t.Errorf("expected CRITICAL severity for GetSecretValue via chain, got %s", chained.Severity)
	}
	if len(chained.AttackPath) != len(wantPath) {
		t.Fatalf("expected %d-hop path, got %d: %+v", len(wantPath), len(chained.AttackPath), chained.AttackPath)
	}
	if chained.AttackPath[0].FromNodeID != workload {
		t.Errorf("expected path to start at %s, got %s", workload, chained.AttackPath[0].FromNodeID)
	}
	for i, step := range wantPath {
		if chained.AttackPath[i].EdgeType != step.edge || chained.AttackPath[i].ToNodeID != step.to {
			t.Errorf("hop %d: expected %s -> %s, got %s -> %s", i, step.edge, step.to, chained.AttackPath[i].EdgeType, chained.AttackPath[i].ToNodeID)
		}
	}
	if !strings.Contains(chained.Explanation, "sts:AssumeRole") {
		t.Errorf("expected explanation to mention role chaining, got %q", chained.Explanation)
	}
	if len(chained.Remediation.Steps) == 0 || !strings.Contains(chained.Remediation.Steps[0], "Break the sts:AssumeRole chain") {
		t.Errorf("expected role-chain remediation first, got %v", chained.Remediation.Steps)
	}
}

func TestAnalyzePrivilegeEscalation(t *testing.T) {
	t.Parallel()

	env, err := snapshot.NewFileStore().Load(context.Background(), "../../test/fixtures/iam-privilege-escalation.json")
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := graph.NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	report, err := NewAnalyzer().Analyze(context.Background(), g, env, corr)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	const (
		ciRunner  = "k8s:prod-eks:ns/build:deployment/ci-runner"
		reports   = "k8s:prod-eks:ns/analytics:deployment/report-builder"
		web       = "k8s:prod-eks:ns/prod:deployment/web"
		secretARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/payments/db-AbCdEf"
	)
	var passRolePath, selfEdit *models.Finding
	for i := range report.Findings {
		f := &report.Findings[i]
		if len(f.AttackPath) == 0 {
			continue
		}
		start := f.AttackPath[0].FromNodeID
		switch {
		case f.RuleID == "IAMPATH-001" && start == ciRunner && f.AffectedResource.ID == secretARN:
			passRolePath = f
		case f.RuleID == "IAMPATH-006" && start == reports:
			selfEdit = f
		case start == web && (f.RuleID == "IAMPATH-001" || f.RuleID == "IAMPATH-006"):
			t.Errorf("web-role has iam:PassRole but no Lambda permissions, yet got finding %q", f.Title)
		}
	}

	if passRolePath == nil {
		t.Fatal("expected IAMPATH-001 for ci-runner reaching prod/payments/db by passing lambda-admin-role to Lambda")
	}
	wantEdges := []models.EdgeType{models.EdgeRunsAs, models.EdgeAssumesRole, models.EdgeCanEscalateTo, models.EdgeCanAccess}
	if len(passRolePath.AttackPath) != len(wantEdges) {
		t.Fatalf("expected %d-hop path, got %+v", len(wantEdges), passRolePath.AttackPath)
	}
	for i, want := range wantEdges {
		if passRolePath.AttackPath[i].EdgeType != want {
			t.Errorf("hop %d: expected %s, got %s", i, want, passRolePath.AttackPath[i].EdgeType)
		}
	}
	if !strings.Contains(passRolePath.Explanation, "privilege escalation") {
		t.Errorf("expected explanation to mention privilege escalation, got %q", passRolePath.Explanation)
	}

	if selfEdit == nil {
		t.Fatal("expected IAMPATH-006 for report-builder, whose role can add inline policies to itself")
	}
	if selfEdit.Severity != models.SeverityCritical {
		t.Errorf("expected CRITICAL self-escalation, got %s", selfEdit.Severity)
	}
	if last := selfEdit.AttackPath[len(selfEdit.AttackPath)-1]; last.EdgeType != models.EdgeCanEscalateTo {
		t.Errorf("expected path to end with CAN_ESCALATE_TO, got %s", last.EdgeType)
	}
	if !strings.Contains(selfEdit.Description, "iam:PutRolePolicy") {
		t.Errorf("expected description to name iam:PutRolePolicy, got %q", selfEdit.Description)
	}
	if len(selfEdit.Remediation.Steps) == 0 {
		t.Error("expected remediation steps for privilege escalation")
	}
}

func TestAnalyzeResourcePolicies(t *testing.T) {
	t.Parallel()

	env, err := snapshot.NewFileStore().Load(context.Background(), "../../test/fixtures/iam-resource-policies.json")
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	corr, err := correlate.NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	g, err := graph.NewBuilder().Build(context.Background(), env, corr)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	report, err := NewAnalyzer().Analyze(context.Background(), g, env, corr)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	const (
		bucketARN = "arn:aws:s3:::prod-exports"
		keyARN    = "arn:aws:kms:us-east-1:123456789012:key/aaaa-bbbb-cccc"
		secretARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/payments/db-AbCdEf"
	)
	var bucket, secret *models.Finding
	for i := range report.Findings {
		f := &report.Findings[i]
		switch f.AffectedResource.ID {
		case bucketARN:
			if f.RuleID == "IAMPATH-001" {
				bucket = f
			}
		case secretARN:
			secret = f
		case keyARN:
			t.Errorf("payments-role has kms:Decrypt in its identity policy, but the key policy never delegates to IAM; got finding %q", f.Title)
		}
	}

	if bucket == nil {
		t.Fatal("expected IAMPATH-001 for batch-export reaching prod-exports through the bucket policy alone")
	}
	if bucket.Severity != models.SeverityHigh {
		t.Errorf("expected HIGH for s3:GetObject, got %s", bucket.Severity)
	}
	if !strings.Contains(bucket.Description, "s3:GetObject") {
		t.Errorf("expected s3:GetObject in description, got %q", bucket.Description)
	}
	var fromBucketPolicy bool
	for _, ev := range bucket.Evidence {
		if ev.Source == "Resource Policy Statement" {
			fromBucketPolicy = true
		}
	}
	if !fromBucketPolicy {
		t.Errorf("expected evidence from the bucket policy, got %+v", bucket.Evidence)
	}
	if secret == nil {
		t.Error("expected the identity-policy grant on prod/payments/db to still be reported")
	}
}
