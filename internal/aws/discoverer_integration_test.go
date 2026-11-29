//go:build integration

package aws

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	awsutil "github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/iampath/iampath/pkg/models"
)

// emulatorAccountID is the single account served by AWS Emulator.
const emulatorAccountID = "000000000000"

func TestDiscoverAgainstAWSEmulator(t *testing.T) {
	endpoint := os.Getenv("IAMPATH_AWS_EMULATOR_ENDPOINT")
	if endpoint == "" {
		t.Skip("set IAMPATH_AWS_EMULATOR_ENDPOINT (see test/emulator/run-integration.sh) to run against AWS Emulator")
	}
	ctx := context.Background()
	cfg, err := awscfg.LoadDefaultConfig(ctx, awscfg.WithRegion("us-east-1"), awscfg.WithBaseEndpoint(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	// This test creates IAM roles and secrets; refuse to run unless the caller is the emulator's account.
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("get caller identity: %v", err)
	}
	if account := awsutil.ToString(identity.Account); account != emulatorAccountID {
		t.Fatalf("refusing to create resources: caller account is %q, expected AWS Emulator account %q", account, emulatorAccountID)
	}
	// The emulator keeps state for its lifetime, so unique names keep reruns independent.
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	iamClient := iam.NewFromConfig(cfg)
	roleName := "iampath-emulator-role-" + suffix
	policyName := "discover-secrets"
	_, err = iamClient.CreateRole(ctx, &iam.CreateRoleInput{RoleName: &roleName, AssumeRolePolicyDocument: awsutil.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	t.Cleanup(func() {
		_, _ = iamClient.DeleteRolePolicy(context.Background(), &iam.DeleteRolePolicyInput{RoleName: &roleName, PolicyName: &policyName})
		_, _ = iamClient.DeleteRole(context.Background(), &iam.DeleteRoleInput{RoleName: &roleName})
	})
	_, err = iamClient.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: &roleName, PolicyName: &policyName, PolicyDocument: awsutil.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`)})
	if err != nil {
		t.Fatalf("put role policy: %v", err)
	}
	secretsClient := secretsmanager.NewFromConfig(cfg)
	secretName := "iampath-emulator-secret-" + suffix
	_, err = secretsClient.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: &secretName, SecretString: awsutil.String("not-collected-by-iampath")})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}
	t.Cleanup(func() {
		_, _ = secretsClient.DeleteSecret(context.Background(), &secretsmanager.DeleteSecretInput{SecretId: &secretName, ForceDeleteWithoutRecovery: awsutil.Bool(true)})
	})
	roleARN := "arn:aws:iam::" + emulatorAccountID + ":role/" + roleName
	_, err = secretsClient.PutResourcePolicy(ctx, &secretsmanager.PutResourcePolicyInput{SecretId: &secretName, ResourcePolicy: awsutil.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + roleARN + `"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`)})
	if err != nil {
		t.Fatalf("put secret resource policy: %v", err)
	}
	kmsClient := kms.NewFromConfig(cfg)
	key, err := kmsClient.CreateKey(ctx, &kms.CreateKeyInput{Description: awsutil.String("iampath-emulator-" + suffix)})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	keyARN := awsutil.ToString(key.KeyMetadata.Arn)
	t.Cleanup(func() {
		_, _ = kmsClient.ScheduleKeyDeletion(context.Background(), &kms.ScheduleKeyDeletionInput{KeyId: key.KeyMetadata.KeyId, PendingWindowInDays: awsutil.Int32(7)})
	})
	discoverer, err := NewDiscoverer(ctx, DiscoverOptions{Region: "us-east-1", EndpointURL: endpoint}, nil)
	if err != nil {
		t.Fatalf("new discoverer: %v", err)
	}
	snapshot, warnings, err := discoverer.Discover(ctx)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if snapshot.AccountID != emulatorAccountID {
		t.Errorf("expected account %q, got %q", emulatorAccountID, snapshot.AccountID)
	}
	var role *models.IAMRole
	for i := range snapshot.IAMRoles {
		if snapshot.IAMRoles[i].Name == roleName {
			role = &snapshot.IAMRoles[i]
		}
	}
	if role == nil {
		t.Fatalf("role %s not discovered among %d roles", roleName, len(snapshot.IAMRoles))
	}
	if len(role.InlinePolicies) != 1 || role.InlinePolicies[0].Name != policyName {
		t.Errorf("expected inline policy %s on %s, got %+v", policyName, roleName, role.InlinePolicies)
	}
	var secret, keyRes *models.AWSResource
	for i := range snapshot.Resources {
		res := &snapshot.Resources[i]
		if res.Type == models.ResourceSecretsManagerSecret && res.Name == secretName {
			secret = res
		}
		if res.Type == models.ResourceKMSKey && res.ARN == keyARN {
			keyRes = res
		}
	}
	if secret == nil {
		t.Fatalf("secret %s not discovered among %d resources", secretName, len(snapshot.Resources))
	}
	if secret.ResourcePolicy == nil || len(secret.ResourcePolicy.Statements) != 1 || secret.ResourcePolicy.Statements[0].Principals["AWS"][0] != roleARN {
		t.Errorf("expected secret resource policy naming %s, got %+v", roleARN, secret.ResourcePolicy)
	}
	if keyRes == nil {
		t.Fatalf("KMS key %s not discovered", keyARN)
	}
	if keyRes.ResourcePolicy == nil || len(keyRes.ResourcePolicy.Statements) == 0 {
		t.Errorf("expected default key policy on %s, got %+v", keyARN, keyRes.ResourcePolicy)
	}
	for _, w := range warnings {
		if w.Component == "s3.GetBucketPolicy" {
			t.Errorf("unexpected bucket policy warning: %+v", w)
		}
	}
}
