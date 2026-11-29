package aws

import "testing"

func TestPolicyDocumentDecodesAWSURLFormat(t *testing.T) {
	t.Parallel()

	doc, err := policyDocument("%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AListBucket%22%2C%22Resource%22%3A%22%2A%22%7D%7D")
	if err != nil {
		t.Fatalf("decode policy document: %v", err)
	}
	if doc.Version != "2012-10-17" || len(doc.Statements) != 1 || doc.Statements[0].Actions[0] != "s3:ListBucket" {
		t.Fatalf("unexpected decoded policy: %#v", doc)
	}
}

func TestPartitionFromARN(t *testing.T) {
	t.Parallel()

	if got := partitionFromARN("arn:aws-us-gov:iam::123456789012:role/audit"); got != "aws-us-gov" {
		t.Errorf("partitionFromARN() = %q, want aws-us-gov", got)
	}
}

func TestResourcePolicyDocumentKeepsRawJSON(t *testing.T) {
	t.Parallel()
	raw := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/app"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*","Condition":{"StringEquals":{"aws:PrincipalTag/team":"a+b"}}}]}`
	doc, err := resourcePolicyDocument(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := doc.Statements[0].Conditions["StringEquals"]["aws:PrincipalTag/team"]; len(got) != 1 || got[0] != "a+b" {
		t.Errorf("expected condition value a+b to survive decoding, got %v", got)
	}
}
