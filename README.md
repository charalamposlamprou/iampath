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

### AWS Emulator Integration Test

Run the live discovery integration test against LocalStack (or another compatible AWS emulator):

```bash
docker compose -f docker-compose.emulator.yml up -d
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
IAMPATH_AWS_EMULATOR_ENDPOINT=http://localhost:4566 \
go test -tags=integration ./internal/aws
```

## Security Principles

- Strictly **read-only** discovery; never modifies IAM policies or Kubernetes manifests.
- Never retrieves or displays secret values (`secretsmanager:GetSecretValue`, `s3:GetObject`, `kms:Decrypt`, or Kubernetes `Secret` payloads).
- Least-privilege AWS IAM policy is documented in [docs/iam-policy.json](docs/iam-policy.json).
- Explicitly distinguishes observed facts from inferred attack paths and reports authorization limitations (e.g., SCPs, runtime condition keys).

## Roadmap

- **Milestone 0 & 1 (Done)**: Project foundation, schemas, offline MVP, policy evaluator, IRSA/Pod Identity correlation, graph builder, CLI.
- **Milestone 2 (Done)**: Live Kubernetes discovery (`client-go`) & RBAC lateral escalation paths.
- **Milestone 3 (Done)**: Live AWS IAM/EKS/resource metadata discovery via the standard credential chain, with graceful warnings for secondary API permissions.
- **Milestone 4 (In progress)**: Multi-hop `sts:AssumeRole` role chaining (done), IAM privilege escalation rules, resource-policy evaluation.
- **Milestone 5**: Interactive React + TypeScript + Cytoscape.js dashboard, Docker, and optional Terraform test lab.
