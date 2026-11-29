# IAMPath Terraform lab

A throwaway AWS environment with every attack path IAMPath detects planted on purpose, plus decoys it must ignore. Use it to check IAMPath against real AWS and Kubernetes APIs instead of fixtures.

**Use a test account.** The lab creates deliberately risky IAM roles. They can only be assumed with ServiceAccount tokens from the lab cluster, which has no nodes, but don't build it in an account that matters.

## Cost

About **$0.10/hour (~$2.40/day)**, almost all of it the EKS control plane. There are no worker nodes, no NAT gateway, and no load balancers. The KMS key and secret add a few cents a day. Destroy the lab when you're done.

## Run it

Requirements: Terraform 1.6+, AWS CLI v2, Go, and credentials for the test account that can create EKS, IAM, KMS, S3, and Secrets Manager resources.

```bash
aws sso login --profile <test-account>         # or however you get credentials
export AWS_PROFILE=<test-account>

make lab-up       # terraform init + apply in us-east-1 (~10 minutes, mostly EKS)
make lab-verify   # scan as the read-only scanner role and check every finding
make lab-down     # terraform destroy
```

`make lab-verify` assumes the lab's `iampath-lab-scanner` role, which has only [`docs/iam-policy.json`](../../docs/iam-policy.json) and the [`iampath-readonly`](../../docs/k8s-clusterrole.yaml) Kubernetes permissions. So it also proves those least-privilege definitions are sufficient. It prints where it saved the snapshot, so you can open it in the dashboard:

```bash
go run ./cmd/iampath dashboard --fixture <printed path>/lab-snapshot.json
```

To use another region: `make lab-up LAB_REGION=eu-west-1`.

## What's planted

| Workload | Path | Expected finding |
|---|---|---|
| `prod/payments-api` | IRSA → `payments` role → payments secret | IAMPATH-001 (critical) |
| `prod/public-web` | mints a `payments-sa` token via RBAC → payments secret | IAMPATH-001 via `CAN_PIVOT_TO`, IAMPATH-005 |
| `data/analytics-worker` | EKS Pod Identity → `analytics` role with `s3:*` on `*` | IAMPATH-002, IAMPATH-003 |
| `prod/orders-api` | `orders` → `deploy` → `data-admin` role chain → payments secret | IAMPATH-001 with three `ASSUMES_ROLE` hops |
| `build/ci-runner` | passes `lambda-admin` to a new Lambda → payments secret | IAMPATH-001 via `CAN_ESCALATE_TO` |
| `analytics/report-builder` | `iam:PutRolePolicy` on its own role | IAMPATH-006 |
| `data/batch-export` | bucket policy grants a role with no S3 permissions | IAMPATH-001 with bucket-policy evidence |
| `dev/broken-app` | IRSA annotation the role's trust policy rejects | IAMPATH-004, and no attack path |

Decoys that must **not** be reported:
- `payments-api` reaching the lab KMS key. Its identity policy allows `kms:Decrypt` on `*`, but the key policy never delegates to IAM.
- `prod/frontend` escalating. It can pass `lambda-admin`, but it can't create functions.

Other roles and resources already in the account also appear in the scan. The check only asserts on the lab's own workloads.

## If something fails

- **Kubernetes resources fail during apply:** the Kubernetes provider authenticates with `aws eks get-token` as you, the cluster creator. Run `make lab-up` again once the cluster is `ACTIVE`.
- **A finding is missing:** the verify output lists discovery warnings first. A permission error there means `docs/iam-policy.json` or `docs/k8s-clusterrole.yaml` is missing something, which is exactly what this lab exists to catch.
- **Destroy fails on the KMS key:** the key policy names the IAM role you applied with. Destroy with that same role.
