//go:build integration

package aws

import (
	"context"
	"os"
	"testing"

	awsutil "github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

func TestDiscoverAgainstAWSEmulator(t *testing.T) {
	endpoint := os.Getenv("IAMPATH_AWS_EMULATOR_ENDPOINT")
	if endpoint == "" {
		t.Skip("set IAMPATH_AWS_EMULATOR_ENDPOINT to run against LocalStack or another AWS emulator")
	}
	ctx := context.Background()
	cfg, err := awscfg.LoadDefaultConfig(ctx, awscfg.WithRegion("us-east-1"), awscfg.WithBaseEndpoint(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	iamClient := iam.NewFromConfig(cfg)
	roleName := "iampath-emulator-role"
	_, err = iamClient.CreateRole(ctx, &iam.CreateRoleInput{RoleName: &roleName, AssumeRolePolicyDocument: awsutil.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	policyName := "discover-secrets"
	_, err = iamClient.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: &roleName, PolicyName: &policyName, PolicyDocument: awsutil.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`)})
	if err != nil {
		t.Fatalf("put role policy: %v", err)
	}
	secretName := "iampath-emulator-secret"
	_, err = secretsmanager.NewFromConfig(cfg).CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: &secretName, SecretString: awsutil.String("not-collected-by-iampath")})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}
	discoverer, err := NewDiscoverer(ctx, DiscoverOptions{Region: "us-east-1", EndpointURL: endpoint}, nil)
	if err != nil {
		t.Fatalf("new discoverer: %v", err)
	}
	snapshot, _, err := discoverer.Discover(ctx)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(snapshot.IAMRoles) == 0 || len(snapshot.Resources) == 0 {
		t.Fatalf("expected IAM roles and resource metadata, got roles=%d resources=%d", len(snapshot.IAMRoles), len(snapshot.Resources))
	}
}
