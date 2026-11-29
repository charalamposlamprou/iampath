output "region" {
  value = var.region
}

output "cluster_name" {
  value = aws_eks_cluster.lab.name
}

output "scanner_role_arn" {
  description = "Read-only role IAMPath scans as."
  value       = aws_iam_role.scanner.arn
}

output "exports_bucket_arn" {
  value = aws_s3_bucket.exports.arn
}

output "payments_secret_arn" {
  value = aws_secretsmanager_secret.payments.arn
}

output "payments_key_arn" {
  value = aws_kms_key.payments.arn
}
