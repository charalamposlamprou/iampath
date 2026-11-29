package models

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// AWSSnapshot captures read-only AWS IAM, EKS, and target resource metadata.
type AWSSnapshot struct {
	AccountID               string                   `json:"accountId"`
	Partition               string                   `json:"partition"`
	Regions                 []string                 `json:"regions,omitempty"`
	EKSClusters             []EKSCluster             `json:"eksClusters,omitempty"`
	PodIdentityAssociations []PodIdentityAssociation `json:"podIdentityAssociations,omitempty"`
	OIDCProviders           []OIDCProvider           `json:"oidcProviders,omitempty"`
	IAMRoles                []IAMRole                `json:"iamRoles"`
	IAMPolicies             []IAMPolicy              `json:"iamPolicies,omitempty"`
	Resources               []AWSResource            `json:"resources,omitempty"`
}

// EKSCluster represents an Amazon EKS cluster and its OIDC issuer URL.
type EKSCluster struct {
	ARN           string `json:"arn"`
	Name          string `json:"name"`
	Region        string `json:"region"`
	OIDCIssuerURL string `json:"oidcIssuerUrl,omitempty"`
}

// PodIdentityAssociation maps a Kubernetes ServiceAccount to an IAM Role via EKS Pod Identity.
type PodIdentityAssociation struct {
	AssociationID  string `json:"associationId"`
	ClusterName    string `json:"clusterName"`
	Region         string `json:"region,omitempty"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
	RoleARN        string `json:"roleArn"`
}

// OIDCProvider represents an IAM OpenID Connect identity provider registered in AWS.
type OIDCProvider struct {
	ARN string `json:"arn"`
	URL string `json:"url"`
}

// IAMRole represents an AWS IAM role and its trust, inline, managed, and boundary policies.
type IAMRole struct {
	ARN                    string         `json:"arn"`
	Name                   string         `json:"name"`
	Path                   string         `json:"path,omitempty"`
	AssumeRolePolicy       PolicyDocument `json:"assumeRolePolicy"`
	AttachedPolicyARNs     []string       `json:"attachedPolicyArns,omitempty"`
	InlinePolicies         []IAMPolicy    `json:"inlinePolicies,omitempty"`
	PermissionsBoundaryARN string         `json:"permissionsBoundaryArn,omitempty"`
}

// IAMPolicy represents an AWS inline or customer/AWS-managed IAM policy.
type IAMPolicy struct {
	ARN          string         `json:"arn,omitempty"`
	Name         string         `json:"name"`
	IsInline     bool           `json:"isInline,omitempty"`
	IsAWSManaged bool           `json:"isAwsManaged,omitempty"`
	Document     PolicyDocument `json:"document"`
}

// PolicyDocument models an AWS IAM JSON policy document.
type PolicyDocument struct {
	Version    string        `json:"Version,omitempty"`
	Statements StatementList `json:"Statement"`
}

// Statement models an AWS IAM policy statement with tolerant JSON unmarshaling.
type Statement struct {
	Sid          string        `json:"Sid,omitempty"`
	Effect       string        `json:"Effect"`
	Principals   PrincipalMap  `json:"Principal,omitempty"`
	Actions      StringOrSlice `json:"Action,omitempty"`
	NotActions   StringOrSlice `json:"NotAction,omitempty"`
	Resources    StringOrSlice `json:"Resource,omitempty"`
	NotResources StringOrSlice `json:"NotResource,omitempty"`
	Conditions   ConditionMap  `json:"Condition,omitempty"`
}

// StringOrSlice unmarshals either a JSON string or a JSON array of strings.
type StringOrSlice []string

// UnmarshalJSON implements tolerant decoding for AWS IAM string-or-array fields.
func (s *StringOrSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return fmt.Errorf("decode string slice: %w", err)
		}
		*s = list
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return fmt.Errorf("decode single string: %w", err)
	}
	*s = []string{single}
	return nil
}

// StatementList unmarshals either a single Statement object or an array of Statements.
type StatementList []Statement

// UnmarshalJSON implements tolerant decoding for AWS IAM Statement object-or-array fields.
func (s *StatementList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []Statement
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return fmt.Errorf("decode statement list: %w", err)
		}
		*s = list
		return nil
	}
	var single Statement
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return fmt.Errorf("decode single statement: %w", err)
	}
	*s = []Statement{single}
	return nil
}

// PrincipalMap unmarshals AWS Principal fields ("*" or {"Service": "..." | ["..."]}).
type PrincipalMap map[string]StringOrSlice

// UnmarshalJSON implements tolerant decoding for AWS IAM Principal fields.
func (p *PrincipalMap) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*p = nil
		return nil
	}
	if trimmed[0] == '"' {
		var wildcard string
		if err := json.Unmarshal(trimmed, &wildcard); err != nil {
			return fmt.Errorf("decode wildcard principal: %w", err)
		}
		*p = PrincipalMap{"*": {wildcard}}
		return nil
	}
	var m map[string]StringOrSlice
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return fmt.Errorf("decode principal map: %w", err)
	}
	*p = m
	return nil
}

// ConditionMap maps condition operator -> condition key -> stringified values.
type ConditionMap map[string]map[string][]string

// UnmarshalJSON decodes AWS IAM Condition blocks where values may be strings, booleans, numbers, or arrays.
func (c *ConditionMap) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*c = nil
		return nil
	}
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("decode condition map: %w", err)
	}
	out := make(ConditionMap, len(raw))
	for op, keys := range raw {
		out[op] = make(map[string][]string, len(keys))
		for k, val := range keys {
			strs, err := decodeScalarOrSlice(val)
			if err != nil {
				return fmt.Errorf("decode condition %s.%s: %w", op, k, err)
			}
			out[op][k] = strs
		}
	}
	*c = out
	return nil
}

func decodeScalarOrSlice(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, err
		}
		res := make([]string, 0, len(items))
		for _, item := range items {
			s, err := decodeScalar(item)
			if err != nil {
				return nil, err
			}
			res = append(res, s)
		}
		return res, nil
	}
	s, err := decodeScalar(trimmed)
	if err != nil {
		return nil, err
	}
	return []string{s}, nil
}

func decodeScalar(raw json.RawMessage) (string, error) {
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return str, nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return strconv.FormatBool(b), nil
	}
	var num json.Number
	if err := json.Unmarshal(raw, &num); err == nil {
		return num.String(), nil
	}
	return "", fmt.Errorf("unsupported condition value %s", string(raw))
}

// AWSResourceType identifies supported AWS target resource categories.
type AWSResourceType string

const (
	ResourceS3Bucket             AWSResourceType = "S3Bucket"
	ResourceSecretsManagerSecret AWSResourceType = "SecretsManagerSecret"
	ResourceKMSKey               AWSResourceType = "KMSKey"
	ResourceRDSInstance          AWSResourceType = "RDSInstance"
)

// AWSResource represents non-sensitive metadata for a target AWS resource.
type AWSResource struct {
	ARN            string            `json:"arn"`
	Type           AWSResourceType   `json:"type"`
	Name           string            `json:"name"`
	Region         string            `json:"region,omitempty"`
	ResourcePolicy *PolicyDocument   `json:"resourcePolicy,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
}
