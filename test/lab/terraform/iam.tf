# Deliberately risky IAM roles. Each one maps to a finding the verify step expects (see test/lab/lab_test.go).
# Workload roles can only be assumed with a ServiceAccount token from this node-less cluster, which no pod
# can obtain, but treat the account as a test account and destroy the lab when done.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# Resolves an assumed-role session to its IAM role ARN, so the KMS key policy can name the operator directly.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  partition   = data.aws_partition.current.partition
  oidc_issuer = replace(aws_eks_cluster.lab.identity[0].oidc[0].issuer, "https://", "")
  role_prefix = "arn:${local.partition}:iam::${local.account_id}:role/${var.name}"

  # IRSA trust: only namespace/name's ServiceAccount token from this cluster may assume the role.
  irsa_trust = { for key, sa in {
    payments = { ns = "prod", name = "payments-sa" }
    orders   = { ns = "prod", name = "orders-sa" }
    frontend = { ns = "prod", name = "frontend-sa" }
    ci       = { ns = "build", name = "ci-sa" }
    reports  = { ns = "analytics", name = "reports-sa" }
    export   = { ns = "data", name = "export-sa" }
    } : key => jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect    = "Allow"
        Principal = { Federated = aws_iam_openid_connect_provider.lab.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "${local.oidc_issuer}:aud" = "sts.amazonaws.com"
            "${local.oidc_issuer}:sub" = "system:serviceaccount:${sa.ns}:${sa.name}"
          }
        }
      }]
  }) }

  service_trust = { for svc in ["lambda.amazonaws.com", "pods.eks.amazonaws.com"] : svc => jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = svc }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  }) }

  read_payments_secret = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.payments.arn
    }]
  })
}

# Scenario: IRSA. prod/payments-api reads the payments secret (CRITICAL IAMPATH-001). It also holds
# kms:Decrypt on "*", which must NOT reach the lab key, because that key policy does not delegate to IAM.
# dev/broken-sa points at this role too, but the trust policy only admits prod/payments-sa (IAMPATH-004).
resource "aws_iam_role" "payments" {
  name               = "${var.name}-payments"
  assume_role_policy = local.irsa_trust["payments"]
}

resource "aws_iam_role_policy" "payments" {
  name = "payments-secret-and-key"
  role = aws_iam_role.payments.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.payments.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = "*" },
    ]
  })
}

# Scenario: EKS Pod Identity with no confused-deputy guard (IAMPATH-003) and s3:* on "*" (IAMPATH-002).
resource "aws_iam_role" "analytics" {
  name               = "${var.name}-analytics"
  assume_role_policy = local.service_trust["pods.eks.amazonaws.com"]
}

resource "aws_iam_role_policy" "analytics" {
  name = "wildcard-s3"
  role = aws_iam_role.analytics.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
  })
}

resource "aws_eks_pod_identity_association" "analytics" {
  cluster_name    = aws_eks_cluster.lab.name
  namespace       = "data"
  service_account = "analytics-sa"
  role_arn        = aws_iam_role.analytics.arn
}

# Scenario: role chaining. orders -> deploy (trust names the account root, identity Allow required)
# -> data-admin (trust names deploy directly) -> payments secret.
resource "aws_iam_role" "orders" {
  name               = "${var.name}-orders"
  assume_role_policy = local.irsa_trust["orders"]
}

resource "aws_iam_role_policy" "orders" {
  name = "assume-deploy"
  role = aws_iam_role.orders.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.deploy.arn }]
  })
}

resource "aws_iam_role" "deploy" {
  name = "${var.name}-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role" "data_admin" {
  name = "${var.name}-data-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.deploy.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "data_admin" {
  name   = "read-payments-secret"
  role   = aws_iam_role.data_admin.id
  policy = local.read_payments_secret
}

# Scenario: escalation by passing a role to Lambda. build/ci-runner can create and invoke a function
# running as lambda-admin, which reads the payments secret.
resource "aws_iam_role" "ci" {
  name               = "${var.name}-ci"
  assume_role_policy = local.irsa_trust["ci"]
}

resource "aws_iam_role_policy" "ci" {
  name = "deploy-functions"
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.lambda_admin.arn },
      { Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" },
    ]
  })
}

resource "aws_iam_role" "lambda_admin" {
  name               = "${var.name}-lambda-admin"
  assume_role_policy = local.service_trust["lambda.amazonaws.com"]
}

resource "aws_iam_role_policy" "lambda_admin" {
  name   = "read-payments-secret"
  role   = aws_iam_role.lambda_admin.id
  policy = local.read_payments_secret
}

# Decoy: prod/frontend can pass lambda-admin but cannot create functions, so no escalation is expected.
resource "aws_iam_role" "frontend" {
  name               = "${var.name}-frontend"
  assume_role_policy = local.irsa_trust["frontend"]
}

resource "aws_iam_role_policy" "frontend" {
  name = "leftover-passrole"
  role = aws_iam_role.frontend.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.lambda_admin.arn }]
  })
}

# Scenario: self-escalation. analytics/report-builder may add inline policies to its own role (IAMPATH-006).
resource "aws_iam_role" "reports" {
  name               = "${var.name}-reports"
  assume_role_policy = local.irsa_trust["reports"]
}

resource "aws_iam_role_policy" "reports" {
  name = "manage-report-policies"
  role = aws_iam_role.reports.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:PutRolePolicy", "iam:GetRolePolicy"], Resource = "${local.role_prefix}-reports" }]
  })
}

# Scenario: resource policy. data/batch-export has no S3 permissions of its own; the bucket policy grants it.
resource "aws_iam_role" "export" {
  name               = "${var.name}-export"
  assume_role_policy = local.irsa_trust["export"]
}

resource "aws_iam_role_policy" "export" {
  name = "write-logs"
  role = aws_iam_role.export.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:/${var.name}/export:*"
    }]
  })
}

# The read-only identity IAMPath scans as: docs/iam-policy.json plus Kubernetes read access (kubernetes.tf).
resource "aws_iam_role" "scanner" {
  name = "${var.name}-scanner"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "scanner" {
  name   = "iampath-readonly"
  role   = aws_iam_role.scanner.id
  policy = file("${path.module}/../../../docs/iam-policy.json")
}

resource "aws_eks_access_entry" "scanner" {
  cluster_name      = aws_eks_cluster.lab.name
  principal_arn     = aws_iam_role.scanner.arn
  kubernetes_groups = ["iampath-readonly"]
}
