#!/usr/bin/env bash
# Scans the Terraform lab as its read-only scanner role and checks every planted finding.
# Prerequisite: `terraform apply` in test/lab/terraform with credentials for the lab account.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${LAB_DIR}/../.." && pwd)"
TF_DIR="${LAB_DIR}/terraform"
OUT_DIR="${IAMPATH_LAB_OUT:-$(mktemp -d)}"

tf_out() { terraform -chdir="${TF_DIR}" output -raw "$1"; }
REGION="$(tf_out region)"
CLUSTER="$(tf_out cluster_name)"
SCANNER_ROLE="$(tf_out scanner_role_arn)"

# Never let emulator settings from another shell redirect these calls.
unset AWS_ENDPOINT_URL AWS_CA_BUNDLE AWS_SHARED_CREDENTIALS_FILE AWS_CONFIG_FILE

echo "Assuming ${SCANNER_ROLE}"
read -r KEY_ID SECRET_KEY SESSION_TOKEN < <(aws sts assume-role \
  --role-arn "${SCANNER_ROLE}" --role-session-name iampath-lab-verify \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
unset AWS_PROFILE
export AWS_ACCESS_KEY_ID="${KEY_ID}" AWS_SECRET_ACCESS_KEY="${SECRET_KEY}" AWS_SESSION_TOKEN="${SESSION_TOKEN}"
export AWS_REGION="${REGION}" AWS_DEFAULT_REGION="${REGION}"

aws sts get-caller-identity --query Arn --output text
aws eks update-kubeconfig --name "${CLUSTER}" --region "${REGION}" --kubeconfig "${OUT_DIR}/kubeconfig" >/dev/null

echo "Scanning lab (snapshot and report in ${OUT_DIR})"
cd "${REPO_DIR}"
go run ./cmd/iampath scan all \
  --aws-region "${REGION}" \
  --kubeconfig "${OUT_DIR}/kubeconfig" \
  --save-snapshot "${OUT_DIR}/lab-snapshot.json" \
  --output json >"${OUT_DIR}/report.json"

IAMPATH_LAB_SNAPSHOT="${OUT_DIR}/lab-snapshot.json" \
IAMPATH_LAB_CLUSTER="${CLUSTER}" \
IAMPATH_LAB_BUCKET_ARN="$(tf_out exports_bucket_arn)" \
IAMPATH_LAB_SECRET_ARN="$(tf_out payments_secret_arn)" \
IAMPATH_LAB_KEY_ARN="$(tf_out payments_key_arn)" \
  go test -tags=lab -count=1 -v ./test/lab

echo "Explore it: go run ./cmd/iampath dashboard --fixture ${OUT_DIR}/lab-snapshot.json"
