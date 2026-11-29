variable "region" {
  description = "AWS region for the lab. IAMPath scans one region per run."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Prefix for every lab resource name."
  type        = string
  default     = "iampath-lab"
}

variable "kubernetes_version" {
  description = "EKS Kubernetes version. Null uses the current EKS default."
  type        = string
  default     = null
}

variable "api_allowed_cidrs" {
  description = "CIDRs allowed to reach the EKS API endpoint. Narrow this to your own IP when you can."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}
