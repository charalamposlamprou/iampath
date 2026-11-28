package models_test

import (
	"encoding/json"
	"testing"

	"github.com/iampath/iampath/pkg/models"
)

func TestPolicyDocumentUnmarshalTolerant(t *testing.T) {
	t.Parallel()

	raw := `{
		"Version": "2012-10-17",
		"Statement": {
			"Sid": "AllowSecretRead",
			"Effect": "Allow",
			"Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC"},
			"Action": "secretsmanager:GetSecretValue",
			"Resource": ["arn:aws:secretsmanager:us-east-1:123456789012:secret:db-*"],
			"Condition": {
				"StringEquals": {
					"oidc.eks.us-east-1.amazonaws.com/id/ABC:aud": "sts.amazonaws.com"
				},
				"Bool": {
					"aws:SecureTransport": true
				}
			}
		}
	}`

	var doc models.PolicyDocument
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unexpected error unmarshaling PolicyDocument: %v", err)
	}

	if len(doc.Statements) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(doc.Statements))
	}
	stmt := doc.Statements[0]
	if stmt.Effect != "Allow" {
		t.Errorf("expected Allow, got %q", stmt.Effect)
	}
	if len(stmt.Actions) != 1 || stmt.Actions[0] != "secretsmanager:GetSecretValue" {
		t.Errorf("unexpected actions: %v", stmt.Actions)
	}
	if len(stmt.Principals["Federated"]) != 1 {
		t.Errorf("unexpected federated principal: %v", stmt.Principals)
	}
	if got := stmt.Conditions["Bool"]["aws:SecureTransport"]; len(got) != 1 || got[0] != "true" {
		t.Errorf("unexpected bool condition decoding: %v", got)
	}
}
