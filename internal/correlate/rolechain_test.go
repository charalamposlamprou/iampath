package correlate

import (
	"context"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

const (
	chainAcct    = "123456789012"
	appRoleARN   = "arn:aws:iam::123456789012:role/app-role"
	adminRoleARN = "arn:aws:iam::123456789012:role/admin-role"
)

func trustAWS(principal string, conds models.ConditionMap) models.PolicyDocument {
	return models.PolicyDocument{Statements: models.StatementList{{
		Effect:     "Allow",
		Principals: models.PrincipalMap{"AWS": {principal}},
		Actions:    models.StringOrSlice{"sts:AssumeRole"},
		Conditions: conds,
	}}}
}

func allowAssume(target string) []models.IAMPolicy {
	return []models.IAMPolicy{{
		Name:     "assume-target",
		IsInline: true,
		Document: models.PolicyDocument{Statements: models.StatementList{{
			Effect:    "Allow",
			Actions:   models.StringOrSlice{"sts:AssumeRole"},
			Resources: models.StringOrSlice{target},
		}}},
	}}
}

func chainEnv(roles []models.IAMRole, policies ...models.IAMPolicy) *models.EnvironmentSnapshot {
	return &models.EnvironmentSnapshot{
		SchemaVersion: models.SchemaVersion,
		Source:        models.SourceFixture,
		AWS: models.AWSSnapshot{
			AccountID:   chainAcct,
			Partition:   "aws",
			IAMRoles:    roles,
			IAMPolicies: policies,
		},
		Kubernetes: models.KubeSnapshot{ClusterName: "prod-eks"},
	}
}

func chainsFrom(t *testing.T, env *models.EnvironmentSnapshot, src string) []RoleChainLink {
	t.Helper()
	res, err := NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	var out []RoleChainLink
	for _, l := range res.RoleChains {
		if l.SourceRole.ARN == src {
			out = append(out, l)
		}
	}
	return out
}

func TestCorrelateRoleChains(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		source     models.IAMRole
		target     models.IAMRole
		policies   []models.IAMPolicy
		wantLink   bool
		wantStatus models.AccessStatus
	}{
		{
			name:       "same-account trust naming role ARN with identity allow",
			source:     models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume(adminRoleARN)},
			target:     models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, nil)},
			wantLink:   true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name:       "same-account trust naming role ARN is sufficient without identity allow",
			source:     models.IAMRole{ARN: appRoleARN, Name: "app-role"},
			target:     models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, nil)},
			wantLink:   true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name:     "account root trust requires identity allow",
			source:   models.IAMRole{ARN: appRoleARN, Name: "app-role"},
			target:   models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS("arn:aws:iam::123456789012:root", nil)},
			wantLink: false,
		},
		{
			name:       "account root trust with identity allow",
			source:     models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume("arn:aws:iam::123456789012:role/*")},
			target:     models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS("arn:aws:iam::123456789012:root", nil)},
			wantLink:   true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name:       "bare account ID trust with identity allow",
			source:     models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume(adminRoleARN)},
			target:     models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(chainAcct, nil)},
			wantLink:   true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name:   "trust conditions constrain the hop",
			source: models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume(adminRoleARN)},
			target: models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, models.ConditionMap{
				"StringEquals": {"sts:ExternalId": {"tenant-42"}},
			})},
			wantLink:   true,
			wantStatus: models.AccessConditionConstrained,
		},
		{
			name: "identity explicit deny blocks even with direct trust",
			source: models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{{
				Name: "deny-assume", IsInline: true,
				Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Deny", Actions: models.StringOrSlice{"sts:AssumeRole"}, Resources: models.StringOrSlice{"*"},
				}}},
			}}},
			target:   models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, nil)},
			wantLink: false,
		},
		{
			name:   "trust policy explicit deny for the source role",
			source: models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume(adminRoleARN)},
			target: models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: models.PolicyDocument{Statements: models.StatementList{
				{Effect: "Allow", Principals: models.PrincipalMap{"AWS": {"arn:aws:iam::123456789012:root"}}, Actions: models.StringOrSlice{"sts:AssumeRole"}},
				{Effect: "Deny", Principals: models.PrincipalMap{"AWS": {appRoleARN}}, Actions: models.StringOrSlice{"sts:AssumeRole"}},
			}}},
			wantLink: false,
		},
		{
			name: "permissions boundary without sts:AssumeRole limits direct trust",
			source: models.IAMRole{
				ARN: appRoleARN, Name: "app-role",
				PermissionsBoundaryARN: "arn:aws:iam::123456789012:policy/s3-only-boundary",
			},
			target: models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, nil)},
			policies: []models.IAMPolicy{{
				ARN:  "arn:aws:iam::123456789012:policy/s3-only-boundary",
				Name: "s3-only-boundary",
				Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Allow", Actions: models.StringOrSlice{"s3:*"}, Resources: models.StringOrSlice{"*"},
				}}},
			}},
			wantLink: false,
		},
		{
			name:     "cross-account direct trust still requires identity allow",
			source:   models.IAMRole{ARN: "arn:aws:iam::999988887777:role/partner-role", Name: "partner-role"},
			target:   models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS("arn:aws:iam::999988887777:role/partner-role", nil)},
			wantLink: false,
		},
		{
			name:       "cross-account direct trust with identity allow",
			source:     models.IAMRole{ARN: "arn:aws:iam::999988887777:role/partner-role", Name: "partner-role", InlinePolicies: allowAssume(adminRoleARN)},
			target:     models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS("arn:aws:iam::999988887777:root", nil)},
			wantLink:   true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name:   "service principal trust does not admit roles",
			source: models.IAMRole{ARN: appRoleARN, Name: "app-role", InlinePolicies: allowAssume(adminRoleARN)},
			target: models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: models.PolicyDocument{Statements: models.StatementList{{
				Effect: "Allow", Principals: models.PrincipalMap{"Service": {"ec2.amazonaws.com"}}, Actions: models.StringOrSlice{"sts:AssumeRole"},
			}}}},
			wantLink: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			links := chainsFrom(t, chainEnv([]models.IAMRole{tc.source, tc.target}, tc.policies...), tc.source.ARN)
			if !tc.wantLink {
				if len(links) != 0 {
					t.Fatalf("expected no role chain, got %+v", links)
				}
				return
			}
			if len(links) != 1 {
				t.Fatalf("expected 1 role chain from %s, got %d", tc.source.ARN, len(links))
			}
			l := links[0]
			if l.TargetRole.ARN != tc.target.ARN {
				t.Errorf("expected target %s, got %s", tc.target.ARN, l.TargetRole.ARN)
			}
			if l.AccessStatus != tc.wantStatus {
				t.Errorf("expected status %s, got %s", tc.wantStatus, l.AccessStatus)
			}
			if len(l.Evidence) == 0 || l.Explanation == "" {
				t.Errorf("expected evidence and explanation, got %+v", l)
			}
		})
	}

	t.Run("role never chains to itself", func(t *testing.T) {
		t.Parallel()
		self := models.IAMRole{ARN: appRoleARN, Name: "app-role", AssumeRolePolicy: trustAWS(appRoleARN, nil), InlinePolicies: allowAssume("*")}
		if links := chainsFrom(t, chainEnv([]models.IAMRole{self}), appRoleARN); len(links) != 0 {
			t.Fatalf("expected no self chain, got %+v", links)
		}
	})

	t.Run("wildcard principal trust is admitted", func(t *testing.T) {
		t.Parallel()
		src := models.IAMRole{ARN: appRoleARN, Name: "app-role"}
		dst := models.IAMRole{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: models.PolicyDocument{Statements: models.StatementList{{
			Effect: "Allow", Principals: models.PrincipalMap{"*": {"*"}}, Actions: models.StringOrSlice{"sts:AssumeRole"},
		}}}}
		if links := chainsFrom(t, chainEnv([]models.IAMRole{src, dst}), appRoleARN); len(links) != 1 {
			t.Fatalf("expected wildcard trust to admit app-role, got %+v", links)
		}
	})
}
