#!/usr/bin/env bash
# Runs the AWS discovery integration test against a local AWS Emulator started with
# `make emulator-up`. Every AWS variable is set here so requests can never reach real AWS.
set -euo pipefail

PORT="${EMULATOR_PORT:-9297}"
EMULATOR_DIR="${HOME}/.aws/emulator/${PORT}"
ENDPOINT="https://127.0.0.1:${PORT}"

unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE

for _ in $(seq 60); do
  if [ -f "${EMULATOR_DIR}/ca.pem" ] &&
    curl -sf --cacert "${EMULATOR_DIR}/ca.pem" "${ENDPOINT}/__admin/health" >/dev/null; then
    break
  fi
  sleep 1
done
if ! curl -sf --cacert "${EMULATOR_DIR}/ca.pem" "${ENDPOINT}/__admin/health" >/dev/null 2>&1; then
  echo "AWS Emulator is not healthy at ${ENDPOINT}; run 'make emulator-up' first" >&2
  exit 1
fi

export AWS_ENDPOINT_URL="${ENDPOINT}"
export AWS_SHARED_CREDENTIALS_FILE="${EMULATOR_DIR}/emulator_credentials"
export AWS_CONFIG_FILE="${EMULATOR_DIR}/config"
export AWS_CA_BUNDLE="${EMULATOR_DIR}/ca.pem"
export AWS_EC2_METADATA_DISABLED=true
export AWS_DISABLE_HOST_PREFIX_INJECTION=true
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export IAMPATH_AWS_EMULATOR_ENDPOINT="${ENDPOINT}"

exec go test -tags=integration -count=1 -v ./internal/aws "$@"
