# IAMPath — AWS & Kubernetes Attack-Path Explorer

IAMPath is an open-source, read-only cloud security analysis tool that answers:

> *"If an attacker compromises a Kubernetes workload, what AWS resources and permissions could they potentially access?"*

It discovers relationships across Kubernetes workloads, ServiceAccounts, IRSA, EKS Pod Identity, AWS IAM roles/policies, and sensitive AWS resources, constructing an attack-path graph with evidence, authorization limitations, and actionable remediation guidance.

## Current Status (Milestone 3 — Live IAM & EKS Identity Discovery)

IAMPath supports both offline snapshot analysis and live read-only Kubernetes discovery:
- **Tolerant AWS & Kubernetes domain schemas** (`pkg/models`)
- **Live Kubernetes discovery** (`internal/kubernetes`) via kubeconfig or in-cluster configuration (Namespaces, Workloads, ServiceAccounts, Roles, ClusterRoles, RoleBindings, ClusterRoleBindings)
- **Pure-Go IAM policy evaluator** (`internal/policy`) supporting `Allow`/`Explicit Deny` precedence, `PermissionsBoundary` intersection, wildcards, and condition/limitation reporting
- **Verified identity & RBAC correlation** (`internal/correlate`) for IRSA, EKS Pod Identity, and Kubernetes RBAC lateral pivots (`serviceaccounts/token` create, `secrets` read, `pods/exec`, workload creation)
- **Resource-policy evaluation** (`internal/policy`): S3 bucket, KMS key, and Secrets Manager policies grant access on their own when they name a role in the same account (still capped by its permissions boundary), cross-account access needs both sides, KMS identity policies only count when the key policy delegates to the account, and S3 object actions are evaluated against object ARNs (`bucket/*`, `bucket/prefix/*`)
- **IAM privilege escalation** (`internal/correlate`): roles that can rewrite their own permissions (`iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`), take over another role's trust policy (`iam:UpdateAssumeRolePolicy`), or pass a role to Lambda, EC2, ECS, Glue, or CloudFormation (`iam:PassRole`) become `CAN_ESCALATE_TO` edges; reaching full account access is reported as IAMPATH-006
- **Multi-hop IAM role chaining** (`internal/correlate`): role-to-role `sts:AssumeRole` hops require the target trust policy to admit the source role, plus an identity-policy Allow unless a same-account trust names the role ARN directly; explicit Deny and permissions boundaries are honored
- **Attack-graph builder & Cytoscape exporter** (`internal/graph`)
- **Findings engine & CLI** (`internal/analyzer`, `cmd/iampath`)
- **Live AWS discovery** (`internal/aws`) via the AWS SDK Go v2 standard credential chain, including IAM role policies, permissions boundaries, OIDC providers, EKS clusters, Pod Identity associations, and S3/Secrets Manager/KMS/RDS metadata

## Quick Start

### Offline Fixture Analysis (No Cloud/Cluster Required)

```bash
# IRSA + EKS Pod Identity scenario
go run ./cmd/iampath scan all --fixture test/fixtures/eks-irsa-and-pod-identity.json

# Kubernetes RBAC lateral pivot (public-web -> token-minter -> payments-sa -> AWS Secret)
go run ./cmd/iampath scan all --fixture test/fixtures/k8s-rbac-pivot.json

# Filter findings by namespace and severity in JSON format
go run ./cmd/iampath findings list \
  --fixture test/fixtures/eks-irsa-and-pod-identity.json \
  --namespace prod \
  --severity critical \
  --output json

# Multi-hop IAM role chaining (orders-api -> orders-role -> deploy-role -> data-admin-role -> secret)
go run ./cmd/iampath scan all --fixture test/fixtures/iam-role-chain.json

# IAM privilege escalation (PassRole to Lambda, and a role that can edit its own policies)
go run ./cmd/iampath scan all --fixture test/fixtures/iam-privilege-escalation.json

# Resource policies (a bucket policy granting a role with no S3 permissions; a KMS key policy that ignores IAM)
go run ./cmd/iampath scan all --fixture test/fixtures/iam-resource-policies.json

# Export the attack graph for Cytoscape.js
go run ./cmd/iampath graph export \
  --fixture test/fixtures/k8s-rbac-pivot.json \
  --format cytoscape
```

### Live Read-Only Kubernetes Scan

```bash
go run ./cmd/iampath scan kubernetes --namespace prod --save-snapshot k8s-snap.json

# Combine live Kubernetes and AWS identity discovery into an attack-path report
go run ./cmd/iampath scan all --aws-region us-east-1

# Pick the cluster by kubeconfig context and scan several regions in one run
# (IAM is read once; EKS, Secrets Manager, KMS, and RDS are read in every listed region)
go run ./cmd/iampath scan all --aws-profile prod-audit --kube-context prod-eu \
  --aws-region eu-west-1,us-east-1 --save-snapshot prod.json

# Save a reusable AWS identity snapshot without contacting Kubernetes
go run ./cmd/iampath scan aws --aws-region us-east-1 --save-snapshot aws-snap.json
```

Least-privilege read-only Kubernetes RBAC manifest is documented in [docs/k8s-clusterrole.yaml](docs/k8s-clusterrole.yaml).

## Development & Testing

```bash
make fmt        # Format Go sources
make vet        # Run go vet
make test-race  # Run all tests with race detector & coverage
make build      # Build bin/iampath

# Run the interactive local dashboard from any saved or fixture snapshot
go run ./cmd/iampath dashboard --fixture test/fixtures/eks-irsa-and-pod-identity.json
```

The dashboard (http://127.0.0.1:8080) lays the graph out left to right from workloads to AWS resources. Selecting a finding highlights its attack path and lists every hop with the evidence that allows it, followed by remediation steps. Click any node or connection to inspect it. Keyboard: `/` filters findings, `j`/`k` move between them, `Esc` steps back, and `+`/`-`/`0` zoom the graph. It makes no external network requests and follows your system light/dark setting.

### Docker

```bash
make docker-build   # builds iampath:dev (runs as a non-root user; includes the AWS CLI for EKS auth)

# Analyze a saved snapshot or fixture
docker run --rm -v "$PWD/test/fixtures:/work:ro" iampath:dev scan all --fixture /work/iam-role-chain.json

# Live scan: pass short-lived credentials as environment variables and mount a kubeconfig
eval "$(aws configure export-credentials --profile prod-audit --format env)"
aws eks update-kubeconfig --name prod --region eu-west-1 --kubeconfig ./prod.kubeconfig  # no --profile: the token uses the exported credentials
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD:/work" iampath:dev scan all --kubeconfig /work/prod.kubeconfig \
  --aws-region eu-west-1 --save-snapshot /work/prod.json

# Dashboard: listen on all interfaces inside the container, publish only on the host's loopback
docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD:/work:ro" iampath:dev \
  dashboard --fixture /work/prod.json --listen 0.0.0.0:8080
```

Exported credentials work for any login method, including SSO, whose token caches need to be writable. That avoids mounting `~/.aws`. On Linux, add `--user "$(id -u):$(id -g)"` so the container can write snapshots into the mounted directory.

### AWS Emulator Integration Test

Run the live discovery integration test against [AWS Emulator](https://github.com/aws/aws-emulator), AWS's local emulator of the AWS APIs. Upstream publishes no prebuilt image, so `make emulator-up` builds one from `test/emulator/Dockerfile` (x86_64 or arm64) and starts it on `https://127.0.0.1:9297`:

```bash
make emulator-up        # build and start the emulator (telemetry off, loopback only)
make test-integration   # point the AWS SDK at the emulator and run go test -tags=integration
make emulator-down
```

CI runs the same steps in the `AWS Emulator Integration` job on every pull request.

The emulator enforces SigV4 with per-run credentials and serves HTTPS with its own CA. It writes both to `~/.aws/emulator/9297/`, and `test/emulator/run-integration.sh` wires them up through `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, and `AWS_CA_BUNDLE`. The script also clears any real AWS credentials from the environment, and the test refuses to create resources unless the caller is the emulator account `000000000000`.

## Security Principles

- Strictly **read-only** discovery; never modifies IAM policies or Kubernetes manifests.
- Never retrieves or displays secret values (`secretsmanager:GetSecretValue`, `s3:GetObject`, `kms:Decrypt`, or Kubernetes `Secret` payloads).
- Least-privilege AWS IAM policy is documented in [docs/iam-policy.json](docs/iam-policy.json).
- Explicitly distinguishes observed facts from inferred attack paths and reports authorization limitations (e.g., SCPs, runtime condition keys).
- Reads resource policy documents (`s3:GetBucketPolicy`, `kms:GetKeyPolicy`, `secretsmanager:GetResourcePolicy`) but never secret values or object contents.

## Roadmap

- **Milestone 0 & 1 (Done)**: Project foundation, schemas, offline MVP, policy evaluator, IRSA/Pod Identity correlation, graph builder, CLI.
- **Milestone 2 (Done)**: Live Kubernetes discovery (`client-go`) & RBAC lateral escalation paths.
- **Milestone 3 (Done)**: Live AWS IAM/EKS/resource metadata discovery via the standard credential chain, with graceful warnings for secondary API permissions.
- **Milestone 4 (Done)**: Multi-hop `sts:AssumeRole` role chaining, IAM privilege escalation rules, resource-policy evaluation.
- **Milestone 5 (Done)**: Interactive dashboard, Terraform test lab in a real AWS account (see [test/lab](test/lab/README.md)), Docker image.
