package correlate

import (
	"context"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

const (
	ciRoleARN     = "arn:aws:iam::123456789012:role/ci-role"
	lambdaRoleARN = "arn:aws:iam::123456789012:role/lambda-admin-role"
)

func allowActions(name string, resource string, actions ...string) models.IAMPolicy {
	return models.IAMPolicy{
		Name:     name,
		IsInline: true,
		Document: models.PolicyDocument{Statements: models.StatementList{{
			Effect:    "Allow",
			Actions:   models.StringOrSlice(actions),
			Resources: models.StringOrSlice{resource},
		}}},
	}
}

func trustService(service string) models.PolicyDocument {
	return models.PolicyDocument{Statements: models.StatementList{{
		Effect:     "Allow",
		Principals: models.PrincipalMap{"Service": {service}},
		Actions:    models.StringOrSlice{"sts:AssumeRole"},
	}}}
}

func escalationsFrom(t *testing.T, env *models.EnvironmentSnapshot, src string) []EscalationLink {
	t.Helper()
	res, err := NewCorrelator().Correlate(context.Background(), env)
	if err != nil {
		t.Fatalf("Correlate failed: %v", err)
	}
	var out []EscalationLink
	for _, l := range res.Escalations {
		if l.SourceRole.ARN == src {
			out = append(out, l)
		}
	}
	return out
}

func TestCorrelatePrivilegeEscalation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		roles         []models.IAMRole
		policies      []models.IAMPolicy
		wantTechnique EscalationTechnique // empty means no escalation expected
		wantTarget    string              // empty means full account access
		wantStatus    models.AccessStatus
	}{
		{
			name: "PutRolePolicy on own role grants full access",
			roles: []models.IAMRole{{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{
				allowActions("self-edit", appRoleARN, "iam:PutRolePolicy"),
			}}},
			wantTechnique: EscalationPutRolePolicy,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "AttachRolePolicy on own role grants full access",
			roles: []models.IAMRole{{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{
				allowActions("self-attach", "arn:aws:iam::123456789012:role/app-*", "iam:AttachRolePolicy"),
			}}},
			wantTechnique: EscalationAttachRolePolicy,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "CreatePolicyVersion on attached customer policy grants full access",
			roles: []models.IAMRole{{
				ARN: appRoleARN, Name: "app-role",
				AttachedPolicyARNs: []string{"arn:aws:iam::123456789012:policy/app-policy"},
			}},
			policies: []models.IAMPolicy{{
				ARN:  "arn:aws:iam::123456789012:policy/app-policy",
				Name: "app-policy",
				Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Allow", Actions: models.StringOrSlice{"iam:CreatePolicyVersion"}, Resources: models.StringOrSlice{"arn:aws:iam::123456789012:policy/app-policy"},
				}}},
			}},
			wantTechnique: EscalationCreatePolicyVersion,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "CreatePolicyVersion cannot change an AWS-managed policy",
			roles: []models.IAMRole{{
				ARN: appRoleARN, Name: "app-role",
				AttachedPolicyARNs: []string{"arn:aws:iam::aws:policy/IAMFullAccessLike"},
			}},
			policies: []models.IAMPolicy{{
				ARN:          "arn:aws:iam::aws:policy/IAMFullAccessLike",
				Name:         "IAMFullAccessLike",
				IsAWSManaged: true,
				Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Allow", Actions: models.StringOrSlice{"iam:CreatePolicyVersion"}, Resources: models.StringOrSlice{"arn:aws:iam::aws:policy/*"},
				}}},
			}},
		},
		{
			name: "PutRolePolicy on an unrelated role does not escalate the source",
			roles: []models.IAMRole{
				{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{allowActions("edit-admin", adminRoleARN, "iam:PutRolePolicy")}},
				{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustService("ec2.amazonaws.com")},
			},
		},
		{
			name: "PutRolePolicy on a role the source can assume grants full access",
			roles: []models.IAMRole{
				{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{allowActions("edit-admin", adminRoleARN, "iam:PutRolePolicy")}},
				{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustAWS(appRoleARN, nil)},
			},
			wantTechnique: EscalationPutRolePolicy,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "UpdateAssumeRolePolicy takes over another role",
			roles: []models.IAMRole{
				{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{allowActions("edit-trust", adminRoleARN, "iam:UpdateAssumeRolePolicy")}},
				{ARN: adminRoleARN, Name: "admin-role", AssumeRolePolicy: trustService("ec2.amazonaws.com")},
			},
			wantTechnique: EscalationUpdateAssumeRolePolicy,
			wantTarget:    adminRoleARN,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "UpdateAssumeRolePolicy cannot reach a role in another account",
			roles: []models.IAMRole{
				{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{allowActions("edit-trust", "*", "iam:UpdateAssumeRolePolicy")}},
				{ARN: "arn:aws:iam::999988887777:role/partner-admin", Name: "partner-admin", AssumeRolePolicy: trustService("ec2.amazonaws.com")},
			},
		},
		{
			name: "PassRole to Lambda with create and invoke",
			roles: []models.IAMRole{
				{ARN: ciRoleARN, Name: "ci-role", InlinePolicies: []models.IAMPolicy{
					allowActions("pass", lambdaRoleARN, "iam:PassRole"),
					allowActions("lambda", "*", "lambda:CreateFunction", "lambda:InvokeFunction"),
				}},
				{ARN: lambdaRoleARN, Name: "lambda-admin-role", AssumeRolePolicy: trustService("lambda.amazonaws.com")},
			},
			wantTechnique: EscalationPassRoleLambda,
			wantTarget:    lambdaRoleARN,
			wantStatus:    models.AccessEffectivePotential,
		},
		{
			name: "PassRole without the compute action does not escalate",
			roles: []models.IAMRole{
				{ARN: ciRoleARN, Name: "ci-role", InlinePolicies: []models.IAMPolicy{allowActions("pass", lambdaRoleARN, "iam:PassRole")}},
				{ARN: lambdaRoleARN, Name: "lambda-admin-role", AssumeRolePolicy: trustService("lambda.amazonaws.com")},
			},
		},
		{
			name: "PassRole to Lambda needs the target to trust Lambda",
			roles: []models.IAMRole{
				{ARN: ciRoleARN, Name: "ci-role", InlinePolicies: []models.IAMPolicy{
					allowActions("pass", lambdaRoleARN, "iam:PassRole"),
					allowActions("lambda", "*", "lambda:CreateFunction", "lambda:InvokeFunction"),
				}},
				{ARN: lambdaRoleARN, Name: "lambda-admin-role", AssumeRolePolicy: trustService("ec2.amazonaws.com")},
			},
		},
		{
			name: "PassRole to EC2 is uncertain without instance profile data",
			roles: []models.IAMRole{
				{ARN: ciRoleARN, Name: "ci-role", InlinePolicies: []models.IAMPolicy{
					allowActions("pass", "*", "iam:PassRole"),
					allowActions("ec2", "*", "ec2:RunInstances"),
				}},
				{ARN: lambdaRoleARN, Name: "ec2-admin-role", AssumeRolePolicy: trustService("ec2.amazonaws.com")},
			},
			wantTechnique: EscalationPassRoleEC2,
			wantTarget:    lambdaRoleARN,
			wantStatus:    models.AccessUncertain,
		},
		{
			name: "explicit Deny on iam actions blocks self-modification",
			roles: []models.IAMRole{{ARN: appRoleARN, Name: "app-role", InlinePolicies: []models.IAMPolicy{
				allowActions("self-edit", appRoleARN, "iam:PutRolePolicy"),
				{Name: "deny-iam", IsInline: true, Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Deny", Actions: models.StringOrSlice{"iam:*"}, Resources: models.StringOrSlice{"*"},
				}}}},
			}}},
		},
		{
			name: "permissions boundary caps self-modification",
			roles: []models.IAMRole{{
				ARN: appRoleARN, Name: "app-role",
				PermissionsBoundaryARN: "arn:aws:iam::123456789012:policy/boundary",
				InlinePolicies:         []models.IAMPolicy{allowActions("self-edit", appRoleARN, "iam:PutRolePolicy")},
			}},
			policies: []models.IAMPolicy{{
				ARN:  "arn:aws:iam::123456789012:policy/boundary",
				Name: "boundary",
				Document: models.PolicyDocument{Statements: models.StatementList{{
					Effect: "Allow", Actions: models.StringOrSlice{"iam:PutRolePolicy", "s3:GetObject"}, Resources: models.StringOrSlice{"*"},
				}}},
			}},
			wantTechnique: EscalationPutRolePolicy,
			wantStatus:    models.AccessUncertain,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			links := escalationsFrom(t, chainEnv(tc.roles, tc.policies...), tc.roles[0].ARN)
			if tc.wantTechnique == "" {
				if len(links) != 0 {
					t.Fatalf("expected no escalation, got %+v", links)
				}
				return
			}
			var found *EscalationLink
			for i := range links {
				if links[i].Technique == tc.wantTechnique {
					found = &links[i]
				}
			}
			if found == nil {
				t.Fatalf("expected %s escalation, got %+v", tc.wantTechnique, links)
			}
			gotTarget := ""
			if found.TargetRole != nil {
				gotTarget = found.TargetRole.ARN
			}
			if gotTarget != tc.wantTarget {
				t.Errorf("expected target %q, got %q", tc.wantTarget, gotTarget)
			}
			if found.AccessStatus != tc.wantStatus {
				t.Errorf("expected status %s, got %s", tc.wantStatus, found.AccessStatus)
			}
			if len(found.Actions) == 0 || len(found.Evidence) == 0 || found.Explanation == "" {
				t.Errorf("expected actions, evidence, and explanation, got %+v", found)
			}
		})
	}
}
