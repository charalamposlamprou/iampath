// Package aws discovers read-only IAM and EKS metadata through the AWS SDK.
package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	awsutil "github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/iampath/iampath/pkg/models"
)

// DiscoverOptions controls AWS SDK configuration. Credentials always use the standard SDK chain.
type DiscoverOptions struct {
	Profile string
	// Regions lists the regions to scan. When empty, Region is used, then the SDK's configured region.
	Regions     []string
	Region      string
	EndpointURL string
}

// Discoverer collects the IAM and EKS metadata needed to validate workload identities. IAM, STS, and
// the S3 bucket listing are global; EKS, Secrets Manager, KMS, and RDS are read in every scanned region.
type Discoverer struct {
	iam      *iam.Client
	sts      *sts.Client
	s3       *s3.Client
	regional []*regionClients
	logger   *slog.Logger
}

// regionClients holds the clients for one region's regional services.
type regionClients struct {
	region  string
	eks     *eks.Client
	secrets *secretsmanager.Client
	kms     *kms.Client
	rds     *rds.Client
}

// NewDiscoverer loads AWS's standard credential chain and creates read-only service clients.
func NewDiscoverer(ctx context.Context, opts DiscoverOptions, logger *slog.Logger) (*Discoverer, error) {
	loadOptions := make([]func(*awscfg.LoadOptions) error, 0, 3)
	if opts.Profile != "" {
		loadOptions = append(loadOptions, awscfg.WithSharedConfigProfile(opts.Profile))
	}
	if first := regionsToScan(opts, ""); len(first) > 0 {
		loadOptions = append(loadOptions, awscfg.WithRegion(first[0]))
	}
	if opts.EndpointURL != "" {
		loadOptions = append(loadOptions, awscfg.WithBaseEndpoint(opts.EndpointURL))
	}
	cfg, err := awscfg.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	regions := regionsToScan(opts, cfg.Region)
	if len(regions) == 0 {
		return nil, fmt.Errorf("AWS region is required; provide --aws-region or configure AWS_REGION")
	}
	if logger == nil {
		logger = slog.Default()
	}
	d := &Discoverer{iam: iam.NewFromConfig(cfg), sts: sts.NewFromConfig(cfg), s3: s3.NewFromConfig(cfg), logger: logger}
	for _, region := range regions {
		rc := cfg.Copy()
		rc.Region = region
		d.regional = append(d.regional, &regionClients{region: region, eks: eks.NewFromConfig(rc), secrets: secretsmanager.NewFromConfig(rc), kms: kms.NewFromConfig(rc), rds: rds.NewFromConfig(rc)})
	}
	return d, nil
}

// regionsToScan returns opts.Regions, else opts.Region, else fallback, without blanks or duplicates.
func regionsToScan(opts DiscoverOptions, fallback string) []string {
	candidates := opts.Regions
	if len(candidates) == 0 {
		candidates = []string{opts.Region}
	}
	var out []string
	seen := make(map[string]bool)
	for _, r := range candidates {
		r = strings.TrimSpace(r)
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if len(out) == 0 && fallback != "" {
		out = []string{fallback}
	}
	return out
}

// Discover returns a SDK-agnostic, read-only AWS snapshot.
func (d *Discoverer) Discover(ctx context.Context) (models.AWSSnapshot, []models.AnalysisWarning, error) {
	if d == nil || d.iam == nil || d.sts == nil || len(d.regional) == 0 {
		return models.AWSSnapshot{}, nil, fmt.Errorf("AWS discoverer is not initialized")
	}
	identity, err := d.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return models.AWSSnapshot{}, nil, fmt.Errorf("get AWS caller identity: %w", err)
	}
	snap := models.AWSSnapshot{AccountID: awsutil.ToString(identity.Account), Partition: partitionFromARN(awsutil.ToString(identity.Arn))}
	if snap.Partition == "" {
		snap.Partition = "aws"
	}
	if err := d.discoverIAM(ctx, &snap); err != nil {
		return models.AWSSnapshot{}, nil, err
	}
	warnings := d.discoverS3(ctx, &snap)
	for _, rc := range d.regional {
		snap.Regions = append(snap.Regions, rc.region)
		d.logger.Debug("discovering regional AWS resources", "region", rc.region)
		warnings = append(warnings, rc.discoverEKS(ctx, &snap)...)
		warnings = append(warnings, rc.discoverResources(ctx, &snap)...)
	}
	return snap, warnings, nil
}

// discoverS3 lists buckets once (the listing is global) and reads each policy from the bucket's own region.
func (d *Discoverer) discoverS3(ctx context.Context, snap *models.AWSSnapshot) []models.AnalysisWarning {
	var warnings []models.AnalysisWarning
	if d.s3 != nil {
		buckets, err := d.s3.ListBuckets(ctx, &s3.ListBucketsInput{})
		if err != nil {
			warnings = append(warnings, warning("s3.ListBuckets", "account", err))
		} else {
			for _, bucket := range buckets.Buckets {
				name := awsutil.ToString(bucket.Name)
				if name == "" {
					continue
				}
				region := awsutil.ToString(bucket.BucketRegion)
				if region == "" {
					region = d.regional[0].region
				}
				resource := models.AWSResource{ARN: fmt.Sprintf("arn:%s:s3:::%s", snap.Partition, name), Type: models.ResourceS3Bucket, Name: name, Region: region}
				policy, err := d.s3.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: &name}, func(o *s3.Options) { o.Region = region })
				if err != nil {
					if !isAPIError(err, "NoSuchBucketPolicy") {
						warnings = append(warnings, warning("s3.GetBucketPolicy", name, err))
					}
				} else if awsutil.ToString(policy.Policy) != "" {
					doc, err := resourcePolicyDocument(awsutil.ToString(policy.Policy))
					if err != nil {
						warnings = append(warnings, warning("s3.GetBucketPolicy", name, err))
					} else {
						resource.ResourcePolicy = &doc
					}
				}
				snap.Resources = append(snap.Resources, resource)
			}
		}
	}
	return warnings
}

func (d *regionClients) discoverResources(ctx context.Context, snap *models.AWSSnapshot) []models.AnalysisWarning {
	var warnings []models.AnalysisWarning
	if d.secrets != nil {
		pager := secretsmanager.NewListSecretsPaginator(d.secrets, &secretsmanager.ListSecretsInput{})
		for pager.HasMorePages() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				warnings = append(warnings, warning("secretsmanager.ListSecrets", d.region, err))
				break
			}
			for _, secret := range page.SecretList {
				arn := awsutil.ToString(secret.ARN)
				if arn == "" {
					continue
				}
				resource := models.AWSResource{ARN: arn, Type: models.ResourceSecretsManagerSecret, Name: awsutil.ToString(secret.Name), Region: d.region, Attributes: nonEmptyAttributes(map[string]string{"kmsKeyId": awsutil.ToString(secret.KmsKeyId)})}
				policy, err := d.secrets.GetResourcePolicy(ctx, &secretsmanager.GetResourcePolicyInput{SecretId: secret.ARN})
				if err != nil {
					warnings = append(warnings, warning("secretsmanager.GetResourcePolicy", arn, err))
				} else if raw := awsutil.ToString(policy.ResourcePolicy); raw != "" {
					if doc, err := resourcePolicyDocument(raw); err != nil {
						warnings = append(warnings, warning("secretsmanager.GetResourcePolicy", arn, err))
					} else {
						resource.ResourcePolicy = &doc
					}
				}
				snap.Resources = append(snap.Resources, resource)
			}
		}
	}
	if d.kms != nil {
		pager := kms.NewListKeysPaginator(d.kms, &kms.ListKeysInput{})
		for pager.HasMorePages() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				warnings = append(warnings, warning("kms.ListKeys", d.region, err))
				break
			}
			for _, key := range page.Keys {
				metadata, err := d.kms.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: key.KeyId})
				if err != nil {
					warnings = append(warnings, warning("kms.DescribeKey", awsutil.ToString(key.KeyId), err))
					continue
				}
				if metadata.KeyMetadata == nil {
					continue
				}
				resource := models.AWSResource{ARN: awsutil.ToString(metadata.KeyMetadata.Arn), Type: models.ResourceKMSKey, Name: awsutil.ToString(metadata.KeyMetadata.KeyId), Region: d.region, Attributes: nonEmptyAttributes(map[string]string{"description": awsutil.ToString(metadata.KeyMetadata.Description)})}
				policy, err := d.kms.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: key.KeyId, PolicyName: awsutil.String("default")})
				if err != nil {
					warnings = append(warnings, warning("kms.GetKeyPolicy", resource.ARN, err))
				} else if raw := awsutil.ToString(policy.Policy); raw != "" {
					if doc, err := resourcePolicyDocument(raw); err != nil {
						warnings = append(warnings, warning("kms.GetKeyPolicy", resource.ARN, err))
					} else {
						resource.ResourcePolicy = &doc
					}
				}
				snap.Resources = append(snap.Resources, resource)
			}
		}
	}
	if d.rds != nil {
		pager := rds.NewDescribeDBInstancesPaginator(d.rds, &rds.DescribeDBInstancesInput{})
		for pager.HasMorePages() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				warnings = append(warnings, warning("rds.DescribeDBInstances", d.region, err))
				break
			}
			for _, instance := range page.DBInstances {
				if arn := awsutil.ToString(instance.DBInstanceArn); arn != "" {
					snap.Resources = append(snap.Resources, models.AWSResource{ARN: arn, Type: models.ResourceRDSInstance, Name: awsutil.ToString(instance.DBInstanceIdentifier), Region: d.region, Attributes: nonEmptyAttributes(map[string]string{"engine": awsutil.ToString(instance.Engine), "kmsKeyId": awsutil.ToString(instance.KmsKeyId)})})
				}
			}
		}
	}
	return warnings
}

func nonEmptyAttributes(attributes map[string]string) map[string]string {
	for key, value := range attributes {
		if value == "" {
			delete(attributes, key)
		}
	}
	if len(attributes) == 0 {
		return nil
	}
	return attributes
}

func (d *Discoverer) discoverIAM(ctx context.Context, snap *models.AWSSnapshot) error {
	roles := iam.NewListRolesPaginator(d.iam, &iam.ListRolesInput{})
	for roles.HasMorePages() {
		page, err := roles.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list IAM roles: %w", err)
		}
		for _, role := range page.Roles {
			boundaryARN := ""
			if role.PermissionsBoundary != nil {
				boundaryARN = awsutil.ToString(role.PermissionsBoundary.PermissionsBoundaryArn)
			}
			model, err := d.role(ctx, awsutil.ToString(role.RoleName), awsutil.ToString(role.Arn), awsutil.ToString(role.Path), awsutil.ToString(role.AssumeRolePolicyDocument), boundaryARN)
			if err != nil {
				return err
			}
			snap.IAMRoles = append(snap.IAMRoles, model)
		}
	}
	providers, err := d.iam.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
	if err != nil {
		return fmt.Errorf("list IAM OIDC providers: %w", err)
	}
	for _, provider := range providers.OpenIDConnectProviderList {
		out, err := d.iam.GetOpenIDConnectProvider(ctx, &iam.GetOpenIDConnectProviderInput{OpenIDConnectProviderArn: provider.Arn})
		if err != nil {
			return fmt.Errorf("get IAM OIDC provider %s: %w", awsutil.ToString(provider.Arn), err)
		}
		snap.OIDCProviders = append(snap.OIDCProviders, models.OIDCProvider{ARN: awsutil.ToString(provider.Arn), URL: awsutil.ToString(out.Url)})
	}
	policyARNs := make(map[string]struct{})
	for _, role := range snap.IAMRoles {
		for _, arn := range role.AttachedPolicyARNs {
			policyARNs[arn] = struct{}{}
		}
		if role.PermissionsBoundaryARN != "" {
			policyARNs[role.PermissionsBoundaryARN] = struct{}{}
		}
	}
	for arn := range policyARNs {
		policy, err := d.iam.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: &arn})
		if err != nil {
			return fmt.Errorf("get managed policy %s: %w", arn, err)
		}
		if policy.Policy == nil || policy.Policy.DefaultVersionId == nil {
			continue
		}
		version, err := d.iam.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: &arn, VersionId: policy.Policy.DefaultVersionId})
		if err != nil {
			return fmt.Errorf("get managed policy version %s: %w", arn, err)
		}
		if version.PolicyVersion == nil {
			continue
		}
		doc, err := policyDocument(awsutil.ToString(version.PolicyVersion.Document))
		if err != nil {
			return fmt.Errorf("decode managed policy %s: %w", arn, err)
		}
		snap.IAMPolicies = append(snap.IAMPolicies, models.IAMPolicy{ARN: arn, Name: awsutil.ToString(policy.Policy.PolicyName), IsAWSManaged: strings.HasPrefix(arn, "arn:aws:iam::aws:policy/"), Document: doc})
	}
	return nil
}

func (d *Discoverer) role(ctx context.Context, name, arn, path, trust, boundaryARN string) (models.IAMRole, error) {
	doc, err := policyDocument(trust)
	if err != nil {
		return models.IAMRole{}, fmt.Errorf("decode trust policy for %s: %w", name, err)
	}
	role := models.IAMRole{Name: name, ARN: arn, Path: path, AssumeRolePolicy: doc, PermissionsBoundaryARN: boundaryARN}
	inline := iam.NewListRolePoliciesPaginator(d.iam, &iam.ListRolePoliciesInput{RoleName: &name})
	for inline.HasMorePages() {
		page, err := inline.NextPage(ctx)
		if err != nil {
			return role, fmt.Errorf("list inline policies for %s: %w", name, err)
		}
		for _, policyName := range page.PolicyNames {
			out, err := d.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: &name, PolicyName: &policyName})
			if err != nil {
				return role, fmt.Errorf("get inline policy %s on %s: %w", policyName, name, err)
			}
			policy, err := policyDocument(awsutil.ToString(out.PolicyDocument))
			if err != nil {
				return role, err
			}
			role.InlinePolicies = append(role.InlinePolicies, models.IAMPolicy{Name: policyName, IsInline: true, Document: policy})
		}
	}
	attached := iam.NewListAttachedRolePoliciesPaginator(d.iam, &iam.ListAttachedRolePoliciesInput{RoleName: &name})
	for attached.HasMorePages() {
		page, err := attached.NextPage(ctx)
		if err != nil {
			return role, fmt.Errorf("list attached policies for %s: %w", name, err)
		}
		for _, policy := range page.AttachedPolicies {
			role.AttachedPolicyARNs = append(role.AttachedPolicyARNs, awsutil.ToString(policy.PolicyArn))
		}
	}
	return role, nil
}

func (d *regionClients) discoverEKS(ctx context.Context, snap *models.AWSSnapshot) []models.AnalysisWarning {
	var warnings []models.AnalysisWarning
	pager := eks.NewListClustersPaginator(d.eks, &eks.ListClustersInput{})
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return append(warnings, warning("eks.ListClusters", d.region, err))
		}
		for _, name := range page.Clusters {
			cluster, err := d.eks.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: &name})
			if err != nil {
				warnings = append(warnings, warning("eks.DescribeCluster", name, err))
				continue
			}
			if cluster.Cluster == nil {
				continue
			}
			snap.EKSClusters = append(snap.EKSClusters, models.EKSCluster{Name: name, ARN: awsutil.ToString(cluster.Cluster.Arn), Region: d.region, OIDCIssuerURL: awsutil.ToString(cluster.Cluster.Identity.Oidc.Issuer)})
			associations := eks.NewListPodIdentityAssociationsPaginator(d.eks, &eks.ListPodIdentityAssociationsInput{ClusterName: &name})
			for associations.HasMorePages() {
				associationPage, err := associations.NextPage(ctx)
				if err != nil {
					warnings = append(warnings, warning("eks.ListPodIdentityAssociations", name, err))
					break
				}
				for _, association := range associationPage.Associations {
					detail, err := d.eks.DescribePodIdentityAssociation(ctx, &eks.DescribePodIdentityAssociationInput{ClusterName: &name, AssociationId: association.AssociationId})
					if err != nil {
						warnings = append(warnings, warning("eks.DescribePodIdentityAssociation", awsutil.ToString(association.AssociationId), err))
						continue
					}
					if detail.Association == nil {
						continue
					}
					snap.PodIdentityAssociations = append(snap.PodIdentityAssociations, models.PodIdentityAssociation{AssociationID: awsutil.ToString(association.AssociationId), ClusterName: name, Region: d.region, Namespace: awsutil.ToString(association.Namespace), ServiceAccount: awsutil.ToString(association.ServiceAccount), RoleARN: awsutil.ToString(detail.Association.RoleArn)})
				}
			}
		}
	}
	return warnings
}

func policyDocument(encoded string) (models.PolicyDocument, error) {
	var doc models.PolicyDocument
	decoded, err := url.QueryUnescape(encoded)
	if err != nil {
		return doc, err
	}
	err = json.Unmarshal([]byte(decoded), &doc)
	return doc, err
}

// resourcePolicyDocument decodes a resource policy (S3, KMS, Secrets Manager), which, unlike IAM
// policy documents, is returned as plain JSON rather than URL-encoded.
func resourcePolicyDocument(raw string) (models.PolicyDocument, error) {
	var doc models.PolicyDocument
	err := json.Unmarshal([]byte(raw), &doc)
	return doc, err
}

func isAPIError(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}

func partitionFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 3)
	if len(parts) == 3 && parts[0] == "arn" {
		return parts[1]
	}
	return ""
}
func warning(component, target string, err error) models.AnalysisWarning {
	return models.AnalysisWarning{Component: component, Target: target, Message: err.Error()}
}
