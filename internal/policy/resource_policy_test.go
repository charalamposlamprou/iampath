package policy

import (
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

const (
	rpRoleARN   = "arn:aws:iam::123456789012:role/app-role"
	rpBucketARN = "arn:aws:s3:::prod-exports"
	rpKeyARN    = "arn:aws:kms:us-east-1:123456789012:key/1111-2222"
	rpSecretARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"
)

func rpStmt(effect string, principal models.PrincipalMap, actions []string, resources []string, conds models.ConditionMap) models.Statement {
	return models.Statement{Effect: effect, Principals: principal, Actions: actions, Resources: resources, Conditions: conds}
}

func rpDoc(stmts ...models.Statement) *models.PolicyDocument {
	return &models.PolicyDocument{Statements: models.StatementList(stmts)}
}

func identity(actions []string, resources ...string) []models.IAMPolicy {
	return []models.IAMPolicy{{Name: "identity", IsInline: true, Document: models.PolicyDocument{Statements: models.StatementList{
		{Effect: "Allow", Actions: actions, Resources: resources},
	}}}}
}

var (
	toRole = models.PrincipalMap{"AWS": {rpRoleARN}}
	toRoot = models.PrincipalMap{"AWS": {"arn:aws:iam::123456789012:root"}}
	toAll  = models.PrincipalMap{"*": {"*"}}
)

func TestResourcePolicyGrants(t *testing.T) {
	t.Parallel()

	boundaryARN := "arn:aws:iam::123456789012:policy/s3-free-boundary"
	boundary := models.IAMPolicy{ARN: boundaryARN, Name: "s3-free-boundary", Document: models.PolicyDocument{Statements: models.StatementList{
		{Effect: "Allow", Actions: []string{"sqs:*"}, Resources: []string{"*"}},
	}}}

	tests := []struct {
		name        string
		role        models.IAMRole
		policies    []models.IAMPolicy
		resource    models.AWSResource
		wantAllowed bool
		wantAction  string
		wantStatus  models.AccessStatus
		wantSource  string // evidence Source expected on the grant
	}{
		{
			name: "bucket policy naming the role grants object access without identity policy",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role"},
			resource: models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRole, []string{"s3:GetObject"}, []string{rpBucketARN + "/*"}, nil))},
			wantAllowed: true, wantAction: "s3:GetObject", wantStatus: models.AccessEffectivePotential, wantSource: "Resource Policy Statement",
		},
		{
			name: "bucket policy naming the account root needs an identity allow",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role"},
			resource: models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRoot, []string{"s3:GetObject"}, []string{rpBucketARN + "/*"}, nil))},
			wantAllowed: false,
		},
		{
			name:     "permissions boundary caps a bucket policy that names the role",
			role:     models.IAMRole{ARN: rpRoleARN, Name: "app-role", PermissionsBoundaryARN: boundaryARN},
			policies: []models.IAMPolicy{boundary},
			resource: models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRole, []string{"s3:GetObject"}, []string{rpBucketARN + "/*"}, nil))},
			wantAllowed: false,
		},
		{
			name: "public bucket policy with a VPC endpoint condition is condition-constrained",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role"},
			resource: models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports",
				ResourcePolicy: rpDoc(rpStmt("Allow", toAll, []string{"s3:GetObject"}, []string{rpBucketARN + "/*"},
					models.ConditionMap{"StringEquals": {"aws:SourceVpce": {"vpce-1234"}}}))},
			wantAllowed: true, wantAction: "s3:GetObject", wantStatus: models.AccessConditionConstrained, wantSource: "Resource Policy Statement",
		},
		{
			name:        "identity policy on bucket/* grants object access",
			role:        models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"s3:GetObject"}, rpBucketARN+"/*")},
			resource:    models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports"},
			wantAllowed: true, wantAction: "s3:GetObject", wantStatus: models.AccessEffectivePotential, wantSource: "IAMPolicy Statement",
		},
		{
			name:        "identity policy on a bucket prefix grants object access",
			role:        models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"s3:GetObject"}, rpBucketARN+"/reports/*")},
			resource:    models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports"},
			wantAllowed: true, wantAction: "s3:GetObject", wantStatus: models.AccessEffectivePotential, wantSource: "IAMPolicy Statement",
		},
		{
			name:        "bucket-level action is not granted by an object ARN",
			role:        models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"s3:ListBucket"}, rpBucketARN+"/*")},
			resource:    models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports"},
			wantAllowed: false,
		},
		{
			name: "KMS key policy without root delegation ignores identity policy",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"kms:Decrypt"}, "*")},
			resource: models.AWSResource{ARN: rpKeyARN, Type: models.ResourceKMSKey, Name: "1111-2222",
				ResourcePolicy: rpDoc(rpStmt("Allow", models.PrincipalMap{"AWS": {"arn:aws:iam::123456789012:role/key-admin"}}, []string{"kms:*"}, []string{"*"}, nil))},
			wantAllowed: false,
		},
		{
			name: "KMS key policy delegating to root honors identity policy",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"kms:Decrypt"}, "*")},
			resource: models.AWSResource{ARN: rpKeyARN, Type: models.ResourceKMSKey, Name: "1111-2222",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRoot, []string{"kms:*"}, []string{"*"}, nil))},
			wantAllowed: true, wantAction: "kms:Decrypt", wantStatus: models.AccessEffectivePotential, wantSource: "IAMPolicy Statement",
		},
		{
			name: "KMS key policy naming the role grants access directly",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role"},
			resource: models.AWSResource{ARN: rpKeyARN, Type: models.ResourceKMSKey, Name: "1111-2222",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRole, []string{"kms:Decrypt"}, []string{"*"}, nil))},
			wantAllowed: true, wantAction: "kms:Decrypt", wantStatus: models.AccessEffectivePotential, wantSource: "Resource Policy Statement",
		},
		{
			name: "secret resource policy naming the role grants GetSecretValue",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role"},
			resource: models.AWSResource{ARN: rpSecretARN, Type: models.ResourceSecretsManagerSecret, Name: "prod/db",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRole, []string{"secretsmanager:GetSecretValue"}, []string{"*"}, nil))},
			wantAllowed: true, wantAction: "secretsmanager:GetSecretValue", wantStatus: models.AccessEffectivePotential, wantSource: "Resource Policy Statement",
		},
		{
			name: "resource policy explicit deny overrides identity allow",
			role: models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"secretsmanager:GetSecretValue"}, "*")},
			resource: models.AWSResource{ARN: rpSecretARN, Type: models.ResourceSecretsManagerSecret, Name: "prod/db",
				ResourcePolicy: rpDoc(rpStmt("Deny", toAll, []string{"secretsmanager:*"}, []string{"*"}, nil))},
			wantAllowed: false,
		},
		{
			name: "cross-account role named by bucket policy still needs identity allow",
			role: models.IAMRole{ARN: "arn:aws:iam::999988887777:role/partner", Name: "partner"},
			resource: models.AWSResource{ARN: rpSecretARN, Type: models.ResourceSecretsManagerSecret, Name: "prod/db",
				ResourcePolicy: rpDoc(rpStmt("Allow", models.PrincipalMap{"AWS": {"arn:aws:iam::999988887777:role/partner"}}, []string{"secretsmanager:GetSecretValue"}, []string{"*"}, nil))},
			wantAllowed: false,
		},
		{
			name: "cross-account role with identity allow and resource policy allow",
			role: models.IAMRole{ARN: "arn:aws:iam::999988887777:role/partner", Name: "partner", InlinePolicies: identity([]string{"secretsmanager:GetSecretValue"}, rpSecretARN)},
			resource: models.AWSResource{ARN: rpSecretARN, Type: models.ResourceSecretsManagerSecret, Name: "prod/db",
				ResourcePolicy: rpDoc(rpStmt("Allow", models.PrincipalMap{"AWS": {"999988887777"}}, []string{"secretsmanager:GetSecretValue"}, []string{"*"}, nil))},
			wantAllowed: true, wantAction: "secretsmanager:GetSecretValue", wantStatus: models.AccessEffectivePotential, wantSource: "Resource Policy Statement",
		},
		{
			name: "cross-account role with identity allow but no resource policy grant",
			role: models.IAMRole{ARN: "arn:aws:iam::999988887777:role/partner", Name: "partner", InlinePolicies: identity([]string{"secretsmanager:GetSecretValue"}, rpSecretARN)},
			resource: models.AWSResource{ARN: rpSecretARN, Type: models.ResourceSecretsManagerSecret, Name: "prod/db",
				ResourcePolicy: rpDoc(rpStmt("Allow", toRoot, []string{"secretsmanager:GetSecretValue"}, []string{"*"}, nil))},
			wantAllowed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grants := DiscoverRoleResourceGrants(tc.role, IndexPolicies(tc.policies), []models.AWSResource{tc.resource})
			var grant *RoleResourceGrant
			for i := range grants {
				if grants[i].ResourceARN == tc.resource.ARN {
					grant = &grants[i]
				}
			}
			if !tc.wantAllowed {
				if grant != nil {
					t.Fatalf("expected no grant on %s, got actions %v (%s)", tc.resource.ARN, grant.Actions, grant.Status)
				}
				return
			}
			if grant == nil {
				t.Fatalf("expected a grant on %s, got %+v", tc.resource.ARN, grants)
			}
			if !containsString(grant.Actions, tc.wantAction) {
				t.Errorf("expected action %s in %v", tc.wantAction, grant.Actions)
			}
			if grant.Status != tc.wantStatus {
				t.Errorf("expected status %s, got %s", tc.wantStatus, grant.Status)
			}
			found := false
			for _, ev := range grant.Evidence {
				if ev.Source == tc.wantSource {
					found = true
				}
			}
			if !found {
				t.Errorf("expected evidence from %q, got %+v", tc.wantSource, grant.Evidence)
			}
		})
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestInsecureTransportDenyDoesNotConstrainAccess(t *testing.T) {
	t.Parallel()
	role := models.IAMRole{ARN: rpRoleARN, Name: "app-role", InlinePolicies: identity([]string{"s3:GetObject"}, rpBucketARN+"/*")}
	secureOnly := rpStmt("Deny", toAll, []string{"s3:*"}, []string{rpBucketARN + "/*"}, models.ConditionMap{"Bool": {"aws:SecureTransport": {"false"}}})
	otherCondition := rpStmt("Deny", toAll, []string{"s3:*"}, []string{rpBucketARN + "/*"}, models.ConditionMap{"StringNotEquals": {"aws:SourceVpce": {"vpce-1"}}})

	for _, tc := range []struct {
		name string
		deny models.Statement
		want models.AccessStatus
	}{
		{"SecureTransport-only deny is ignored", secureOnly, models.AccessEffectivePotential},
		{"other conditional deny stays uncertain", otherCondition, models.AccessUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := models.AWSResource{ARN: rpBucketARN, Type: models.ResourceS3Bucket, Name: "prod-exports", ResourcePolicy: rpDoc(tc.deny)}
			grants := DiscoverRoleResourceGrants(role, nil, []models.AWSResource{res})
			if len(grants) != 1 || grants[0].Status != tc.want {
				t.Fatalf("expected one grant with status %s, got %+v", tc.want, grants)
			}
		})
	}
}
