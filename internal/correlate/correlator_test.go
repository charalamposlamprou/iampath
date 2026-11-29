package correlate

import (
	"context"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestCorrelateIRSAAndPodIdentity(t *testing.T) {
	t.Parallel()

	oidcURL := "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
	oidcARN := "arn:aws:iam::123456789012:oidc-provider/" + oidcURL

	baseEnv := func() *models.EnvironmentSnapshot {
		return &models.EnvironmentSnapshot{
			SchemaVersion: models.SchemaVersion,
			Source:        models.SourceFixture,
			AWS: models.AWSSnapshot{
				AccountID: "123456789012",
				Partition: "aws",
				OIDCProviders: []models.OIDCProvider{
					{ARN: oidcARN, URL: oidcURL},
				},
			},
			Kubernetes: models.KubeSnapshot{
				ClusterName:   "prod-eks",
				OIDCIssuerURL: "https://" + oidcURL,
			},
		}
	}

	t.Run("valid IRSA exact subject match", func(t *testing.T) {
		t.Parallel()
		env := baseEnv()
		env.Kubernetes.ServiceAccounts = []models.ServiceAccount{{
			ID:          "k8s:prod-eks:ns/prod:sa/payments",
			Namespace:   "prod",
			Name:        "payments",
			Annotations: map[string]string{irsaRoleAnnotation: "arn:aws:iam::123456789012:role/payments-role"},
		}}
		env.AWS.IAMRoles = []models.IAMRole{{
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
							oidcURL + ":sub": {"system:serviceaccount:prod:payments"},
						},
					},
				}},
			},
		}}

		res, err := NewCorrelator().Correlate(context.Background(), env)
		if err != nil {
			t.Fatalf("Correlate failed: %v", err)
		}
		if len(res.IdentityLinks) != 1 || len(res.MisconfiguredLinks) != 0 {
			t.Fatalf("expected 1 identity link and 0 misconfigured, got %d / %d", len(res.IdentityLinks), len(res.MisconfiguredLinks))
		}
		if len(res.IdentityLinks[0].TrustFlags) != 0 {
			t.Errorf("expected no trust flags, got %v", res.IdentityLinks[0].TrustFlags)
		}
	})

	t.Run("IRSA annotation rejected when trust policy targets different SA", func(t *testing.T) {
		t.Parallel()
		env := baseEnv()
		env.Kubernetes.ServiceAccounts = []models.ServiceAccount{{
			ID:          "k8s:prod-eks:ns/dev:sa/intruder",
			Namespace:   "dev",
			Name:        "intruder",
			Annotations: map[string]string{irsaRoleAnnotation: "arn:aws:iam::123456789012:role/payments-role"},
		}}
		env.AWS.IAMRoles = []models.IAMRole{{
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
							oidcURL + ":sub": {"system:serviceaccount:prod:payments"},
						},
					},
				}},
			},
		}}

		res, err := NewCorrelator().Correlate(context.Background(), env)
		if err != nil {
			t.Fatalf("Correlate failed: %v", err)
		}
		if len(res.IdentityLinks) != 0 {
			t.Fatalf("expected 0 identity links when trust mismatches, got %d", len(res.IdentityLinks))
		}
		if len(res.MisconfiguredLinks) != 1 {
			t.Fatalf("expected 1 misconfigured link, got %d", len(res.MisconfiguredLinks))
		}
	})

	t.Run("IRSA wildcard sub flagged", func(t *testing.T) {
		t.Parallel()
		env := baseEnv()
		env.Kubernetes.ServiceAccounts = []models.ServiceAccount{{
			ID:          "k8s:prod-eks:ns/prod:sa/any",
			Namespace:   "prod",
			Name:        "any",
			Annotations: map[string]string{irsaRoleAnnotation: "arn:aws:iam::123456789012:role/wide-role"},
		}}
		env.AWS.IAMRoles = []models.IAMRole{{
			ARN:  "arn:aws:iam::123456789012:role/wide-role",
			Name: "wide-role",
			AssumeRolePolicy: models.PolicyDocument{
				Statements: models.StatementList{{
					Effect:     "Allow",
					Principals: models.PrincipalMap{"Federated": {oidcARN}},
					Actions:    models.StringOrSlice{"sts:AssumeRoleWithWebIdentity"},
					Conditions: models.ConditionMap{
						"StringLike": {
							oidcURL + ":sub": {"system:serviceaccount:prod:*"},
						},
					},
				}},
			},
		}}

		res, err := NewCorrelator().Correlate(context.Background(), env)
		if err != nil {
			t.Fatalf("Correlate failed: %v", err)
		}
		if len(res.IdentityLinks) != 1 {
			t.Fatalf("expected 1 identity link, got %d", len(res.IdentityLinks))
		}
		flags := res.IdentityLinks[0].TrustFlags
		if len(flags) == 0 {
			t.Fatal("expected trust flags for wildcard sub & missing aud")
		}
	})

	t.Run("EKS Pod Identity flags missing source guard", func(t *testing.T) {
		t.Parallel()
		env := baseEnv()
		env.Kubernetes.ServiceAccounts = []models.ServiceAccount{{
			ID:        "k8s:prod-eks:ns/data:sa/worker",
			Namespace: "data",
			Name:      "worker",
		}}
		env.AWS.PodIdentityAssociations = []models.PodIdentityAssociation{{
			AssociationID:  "a-12345",
			ClusterName:    "prod-eks",
			Namespace:      "data",
			ServiceAccount: "worker",
			RoleARN:        "arn:aws:iam::123456789012:role/pod-id-role",
		}}
		env.AWS.IAMRoles = []models.IAMRole{{
			ARN:  "arn:aws:iam::123456789012:role/pod-id-role",
			Name: "pod-id-role",
			AssumeRolePolicy: models.PolicyDocument{
				Statements: models.StatementList{{
					Effect:     "Allow",
					Principals: models.PrincipalMap{"Service": {"pods.eks.amazonaws.com"}},
					Actions:    models.StringOrSlice{"sts:AssumeRole", "sts:TagSession"},
				}},
			},
		}}

		res, err := NewCorrelator().Correlate(context.Background(), env)
		if err != nil {
			t.Fatalf("Correlate failed: %v", err)
		}
		if len(res.IdentityLinks) != 1 {
			t.Fatalf("expected 1 identity link, got %d", len(res.IdentityLinks))
		}
		link := res.IdentityLinks[0]
		if link.Mechanism != MechanismEKSPodIdentity {
			t.Errorf("expected EKS_POD_IDENTITY, got %q", link.Mechanism)
		}
		if len(link.TrustFlags) != 1 || link.TrustFlags[0] != TrustFlagMissingSourceGuard {
			t.Errorf("expected TrustFlagMissingSourceGuard, got %v", link.TrustFlags)
		}
	})
}

func TestCorrelateSameClusterNameInTwoRegions(t *testing.T) {
	t.Parallel()

	usIssuer := "oidc.eks.us-east-1.amazonaws.com/id/USPROD"
	euIssuer := "oidc.eks.eu-west-1.amazonaws.com/id/EUPROD"
	euOIDC := "arn:aws:iam::123456789012:oidc-provider/" + euIssuer
	roleARN := "arn:aws:iam::123456789012:role/payments-role"

	env := &models.EnvironmentSnapshot{
		SchemaVersion: models.SchemaVersion,
		Source:        models.SourceLive,
		AWS: models.AWSSnapshot{
			AccountID: "123456789012",
			Partition: "aws",
			Regions:   []string{"us-east-1", "eu-west-1"},
			EKSClusters: []models.EKSCluster{
				{ARN: "arn:aws:eks:us-east-1:123456789012:cluster/prod", Name: "prod", Region: "us-east-1", OIDCIssuerURL: "https://" + usIssuer},
				{ARN: "arn:aws:eks:eu-west-1:123456789012:cluster/prod", Name: "prod", Region: "eu-west-1", OIDCIssuerURL: "https://" + euIssuer},
			},
			OIDCProviders: []models.OIDCProvider{
				{ARN: "arn:aws:iam::123456789012:oidc-provider/" + usIssuer, URL: usIssuer},
				{ARN: euOIDC, URL: euIssuer},
			},
			PodIdentityAssociations: []models.PodIdentityAssociation{
				{AssociationID: "a-us", ClusterName: "prod", Region: "us-east-1", Namespace: "prod", ServiceAccount: "worker-sa", RoleARN: roleARN},
			},
			IAMRoles: []models.IAMRole{{
				ARN:  roleARN,
				Name: "payments-role",
				AssumeRolePolicy: models.PolicyDocument{Statements: models.StatementList{
					{
						Effect:     "Allow",
						Principals: models.PrincipalMap{"Federated": {euOIDC}},
						Actions:    models.StringOrSlice{"sts:AssumeRoleWithWebIdentity"},
						Conditions: models.ConditionMap{"StringEquals": {
							euIssuer + ":aud": {"sts.amazonaws.com"},
							euIssuer + ":sub": {"system:serviceaccount:prod:payments-sa"},
						}},
					},
					{Effect: "Allow", Principals: models.PrincipalMap{"Service": {"pods.eks.amazonaws.com"}}, Actions: models.StringOrSlice{"sts:AssumeRole", "sts:TagSession"}},
				}},
			}},
		},
		Kubernetes: models.KubeSnapshot{
			ClusterName: "prod",
			Region:      "eu-west-1",
			ServiceAccounts: []models.ServiceAccount{
				{ID: "k8s:prod:ns/prod:sa/payments-sa", Namespace: "prod", Name: "payments-sa", Annotations: map[string]string{irsaRoleAnnotation: roleARN}},
				{ID: "k8s:prod:ns/prod:sa/worker-sa", Namespace: "prod", Name: "worker-sa"},
			},
		},
	}

	res, err := NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	if len(res.IdentityLinks) != 1 || res.IdentityLinks[0].Mechanism != MechanismIRSA {
		t.Fatalf("expected only the IRSA link validated against the eu-west-1 issuer, got %+v", res.IdentityLinks)
	}
	if len(res.MisconfiguredLinks) != 0 {
		t.Errorf("expected no misconfigured links, got %+v", res.MisconfiguredLinks)
	}
}
