# IAMPath Architecture

## Overview

IAMPath is a read-only security analysis tool that maps potential attack paths from Kubernetes workloads to AWS resources. It cleanly separates **discovery**, **correlation**, **policy evaluation**, **graph construction**, and **finding analysis** through an SDK-agnostic `EnvironmentSnapshot` boundary (`pkg/models`).

```text
  [Live AWS APIs] ──► internal/aws ─────────┐
                                            ▼
  [Live K8s API]  ──► internal/kubernetes ──┼─► EnvironmentSnapshot ──► internal/correlate
                                            ▲                                  │
  [JSON Fixtures] ──► internal/snapshot ────┘                                  ▼
                                                                        internal/graph
                                                                               │
                                                                               ▼
                                                 internal/output ◄──── internal/analyzer
```

## Architectural Decisions

1. **Cohesive Discovery Packages (`internal/aws`, `internal/kubernetes`)**:
   Instead of premature micro-packages (`aws/iam`, `aws/eks`, `aws/resources`), AWS and Kubernetes discovery are organized as cohesive packages that never import one another. Cross-domain correlation lives exclusively in `internal/correlate`.
2. **Offline-First `EnvironmentSnapshot` Contract (`internal/snapshot`)**:
   All analysis runs against `models.EnvironmentSnapshot`, enabling deterministic offline testing, CI golden-file verification, and repeatable graph exports without live cloud credentials.
3. **Pure-Go Policy Engine (`internal/policy`)**:
   IAM policy evaluation runs in pure Go with an iterative wildcard matcher (preventing regex/ReDoS overhead). Effective permissions are evaluated at the **IAM Role level**, combining inline policies, managed policies, `PermissionsBoundary` intersection, and `Explicit Deny` precedence.
4. **Honest Authorization Modeling**:
   IAMPath never claims full AWS runtime simulation. Edges and findings report one of:
   - `EFFECTIVE_POTENTIAL`
   - `CONDITION_CONSTRAINED`
   - `BLOCKED_BY_EXPLICIT_DENY`
   - `UNCERTAIN`
   alongside explicit `Limitations` (e.g., AWS Organizations SCPs, session policies, VPC endpoint policies).
5. **No Graph Database**:
   Analysis uses an in-memory adjacency graph (`models.Graph`) with deterministic node/edge IDs and direct Cytoscape.js export (`internal/graph`).

## Security Invariants

- All discovery operations are strictly read-only (`docs/iam-policy.json`).
- Data-plane secret/object reads (`secretsmanager:GetSecretValue`, `s3:GetObject`, `kms:Decrypt`, Kubernetes `secrets` resources) are never requested or displayed.
- Resource policies (S3 bucket, KMS key, Secrets Manager) are evaluated alongside identity policies following AWS evaluation logic; the resource policy *document* is read, never the data it protects.
- ServiceAccount IRSA annotations are never trusted blindly; IAMPath validates cluster OIDC issuer registration and IAM role trust conditions (`sub`, `aud`, `Explicit Deny`).
