terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 3.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "iampath-lab"
      ManagedBy = "terraform"
      Purpose   = "Deliberately misconfigured test environment; destroy after use"
    }
  }
}

# Fetch a fresh token per call: a token read at plan time can expire while the cluster is being created.
provider "kubernetes" {
  host                   = aws_eks_cluster.lab.endpoint
  cluster_ca_certificate = base64decode(aws_eks_cluster.lab.certificate_authority[0].data)

  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", aws_eks_cluster.lab.name, "--region", var.region]
  }
}
