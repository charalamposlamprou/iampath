package policy

import (
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestMatchWildcard(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		pattern       string
		value         string
		caseSensitive bool
		want          bool
	}{
		{"exact action insensitive", "secretsmanager:GetSecretValue", "secretsmanager:getsecretvalue", false, true},
		{"wildcard suffix", "s3:Get*", "s3:GetObject", false, true},
		{"wildcard all", "*", "iam:PassRole", false, true},
		{"single char question", "s3:GetObject?", "s3:GetObjects", false, true},
		{"arn case sensitive match", "arn:aws:s3:::prod-data/*", "arn:aws:s3:::prod-data/key.json", true, true},
		{"arn case sensitive mismatch", "arn:aws:s3:::Prod-Data/*", "arn:aws:s3:::prod-data/key.json", true, false},
		{"non matching prefix", "rds:Describe*", "s3:ListBuckets", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchWildcard(tc.pattern, tc.value, tc.caseSensitive); got != tc.want {
				t.Errorf("MatchWildcard(%q, %q, %v) = %v, want %v", tc.pattern, tc.value, tc.caseSensitive, got, tc.want)
			}
		})
	}
}

func TestEvaluateRoleAction(t *testing.T) {
	t.Parallel()

	secret := &models.AWSResource{
		ARN:  "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-AbCdEf",
		Type: models.ResourceSecretsManagerSecret,
		Name: "prod-db",
	}

	allowSecretPolicy := models.IAMPolicy{
		ARN:  "arn:aws:iam::123456789012:policy/AllowSecret",
		Name: "AllowSecret",
		Document: models.PolicyDocument{
			Statements: models.StatementList{
				{
					Effect:    "Allow",
					Actions:   models.StringOrSlice{"secretsmanager:GetSecretValue"},
					Resources: models.StringOrSlice{"arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-*"},
				},
			},
		},
	}

	denySecretPolicy := models.IAMPolicy{
		ARN:  "arn:aws:iam::123456789012:policy/DenySecret",
		Name: "DenySecret",
		Document: models.PolicyDocument{
			Statements: models.StatementList{
				{
					Effect:    "Deny",
					Actions:   models.StringOrSlice{"secretsmanager:*"},
					Resources: models.StringOrSlice{"*"},
				},
			},
		},
	}

	conditionalAllowPolicy := models.IAMPolicy{
		ARN:  "arn:aws:iam::123456789012:policy/CondAllow",
		Name: "CondAllow",
		Document: models.PolicyDocument{
			Statements: models.StatementList{
				{
					Effect:     "Allow",
					Actions:    models.StringOrSlice{"secretsmanager:GetSecretValue"},
					Resources:  models.StringOrSlice{"*"},
					Conditions: models.ConditionMap{"StringEquals": {"aws:PrincipalTag/team": {"payments"}}},
				},
			},
		},
	}

	readOnlyBoundary := models.IAMPolicy{
		ARN:  "arn:aws:iam::123456789012:policy/S3OnlyBoundary",
		Name: "S3OnlyBoundary",
		Document: models.PolicyDocument{
			Statements: models.StatementList{
				{
					Effect:    "Allow",
					Actions:   models.StringOrSlice{"s3:GetObject"},
					Resources: models.StringOrSlice{"*"},
				},
			},
		},
	}

	idx := IndexPolicies([]models.IAMPolicy{allowSecretPolicy, denySecretPolicy, conditionalAllowPolicy, readOnlyBoundary})

	cases := []struct {
		name       string
		role       models.IAMRole
		wantAllow  bool
		wantStatus models.AccessStatus
	}{
		{
			name: "allowed without conditions",
			role: models.IAMRole{
				ARN:                "arn:aws:iam::123456789012:role/app",
				AttachedPolicyARNs: []string{allowSecretPolicy.ARN},
			},
			wantAllow:  true,
			wantStatus: models.AccessEffectivePotential,
		},
		{
			name: "explicit deny overrides allow in sibling policy",
			role: models.IAMRole{
				ARN:                "arn:aws:iam::123456789012:role/app-denied",
				AttachedPolicyARNs: []string{allowSecretPolicy.ARN, denySecretPolicy.ARN},
			},
			wantAllow:  false,
			wantStatus: models.AccessBlockedByDeny,
		},
		{
			name: "condition constrained allow",
			role: models.IAMRole{
				ARN:                "arn:aws:iam::123456789012:role/app-cond",
				AttachedPolicyARNs: []string{conditionalAllowPolicy.ARN},
			},
			wantAllow:  true,
			wantStatus: models.AccessConditionConstrained,
		},
		{
			name: "permissions boundary blocks action outside boundary",
			role: models.IAMRole{
				ARN:                    "arn:aws:iam::123456789012:role/app-bounded",
				AttachedPolicyARNs:     []string{allowSecretPolicy.ARN},
				PermissionsBoundaryARN: readOnlyBoundary.ARN,
			},
			wantAllow: false,
		},
		{
			name: "missing permissions boundary marks uncertain",
			role: models.IAMRole{
				ARN:                    "arn:aws:iam::123456789012:role/app-missing-boundary",
				AttachedPolicyARNs:     []string{allowSecretPolicy.ARN},
				PermissionsBoundaryARN: "arn:aws:iam::123456789012:policy/DoesNotExist",
			},
			wantAllow:  true,
			wantStatus: models.AccessUncertain,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := EvaluateRoleAction(tc.role, idx, "secretsmanager:GetSecretValue", secret)
			if got.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v, want %v (limitations=%v)", got.Allowed, tc.wantAllow, got.Limitations)
			}
			if tc.wantStatus != "" && got.Status != tc.wantStatus {
				t.Errorf("Status = %q, want %q", got.Status, tc.wantStatus)
			}
		})
	}
}
