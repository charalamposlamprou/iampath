# Namespaces, ServiceAccounts, RBAC, and workloads. Deployments use replicas = 0: the cluster has no nodes,
# and IAMPath only needs the workload specs.

locals {
  namespaces = toset(["prod", "data", "build", "analytics", "dev"])

  service_accounts = {
    "prod/payments-sa"     = aws_iam_role.payments.arn
    "prod/orders-sa"       = aws_iam_role.orders.arn
    "prod/frontend-sa"     = aws_iam_role.frontend.arn
    "prod/web-sa"          = null
    "data/analytics-sa"    = null # mapped through EKS Pod Identity instead of an annotation
    "data/export-sa"       = aws_iam_role.export.arn
    "build/ci-sa"          = aws_iam_role.ci.arn
    "analytics/reports-sa" = aws_iam_role.reports.arn
    "dev/broken-sa"        = aws_iam_role.payments.arn # trust policy does not admit this SA
  }

  workloads = {
    "prod/payments-api"        = "payments-sa"
    "prod/orders-api"          = "orders-sa"
    "prod/frontend"            = "frontend-sa"
    "prod/public-web"          = "web-sa"
    "data/analytics-worker"    = "analytics-sa"
    "data/batch-export"        = "export-sa"
    "build/ci-runner"          = "ci-sa"
    "analytics/report-builder" = "reports-sa"
    "dev/broken-app"           = "broken-sa"
  }
}

resource "kubernetes_namespace_v1" "lab" {
  for_each = local.namespaces
  metadata {
    name = each.key
  }

  depends_on = [aws_eks_cluster.lab]
}

resource "kubernetes_service_account_v1" "lab" {
  for_each = local.service_accounts
  metadata {
    namespace   = kubernetes_namespace_v1.lab[split("/", each.key)[0]].metadata[0].name
    name        = split("/", each.key)[1]
    annotations = each.value == null ? {} : { "eks.amazonaws.com/role-arn" = each.value }
  }
}

resource "kubernetes_deployment_v1" "lab" {
  for_each         = local.workloads
  wait_for_rollout = false

  metadata {
    namespace = kubernetes_namespace_v1.lab[split("/", each.key)[0]].metadata[0].name
    name      = split("/", each.key)[1]
  }

  spec {
    replicas = 0
    selector {
      match_labels = { app = split("/", each.key)[1] }
    }
    template {
      metadata {
        labels = { app = split("/", each.key)[1] }
      }
      spec {
        service_account_name = kubernetes_service_account_v1.lab["${split("/", each.key)[0]}/${each.value}"].metadata[0].name
        container {
          name    = "app"
          image   = "public.ecr.aws/docker/library/busybox:1.37"
          command = ["sleep", "infinity"]
        }
      }
    }
  }
}

# Scenario: RBAC lateral pivot. prod/web-sa can mint tokens for any ServiceAccount in prod, including
# payments-sa, so public-web reaches the payments secret (IAMPATH-001 via CAN_PIVOT_TO, IAMPATH-005).
resource "kubernetes_role_v1" "token_minter" {
  metadata {
    namespace = kubernetes_namespace_v1.lab["prod"].metadata[0].name
    name      = "token-minter"
  }
  rule {
    api_groups = [""]
    resources  = ["serviceaccounts/token"]
    verbs      = ["create"]
  }
}

resource "kubernetes_role_binding_v1" "token_minter" {
  metadata {
    namespace = kubernetes_namespace_v1.lab["prod"].metadata[0].name
    name      = "web-mint-tokens"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.token_minter.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    namespace = "prod"
    name      = kubernetes_service_account_v1.lab["prod/web-sa"].metadata[0].name
  }
}

# Read-only access for the scanner role, matching docs/k8s-clusterrole.yaml.
resource "kubernetes_cluster_role_v1" "iampath_readonly" {
  metadata {
    name = "iampath-readonly"
  }
  rule {
    api_groups = [""]
    resources  = ["namespaces", "pods", "serviceaccounts"]
    verbs      = ["get", "list"]
  }
  rule {
    api_groups = ["apps"]
    resources  = ["deployments", "statefulsets", "daemonsets"]
    verbs      = ["get", "list"]
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs      = ["get", "list"]
  }

  depends_on = [aws_eks_cluster.lab]
}

resource "kubernetes_cluster_role_binding_v1" "iampath_readonly" {
  metadata {
    name = "iampath-readonly"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.iampath_readonly.metadata[0].name
  }
  subject {
    kind      = "Group"
    name      = "iampath-readonly"
    api_group = "rbac.authorization.k8s.io"
  }
}
