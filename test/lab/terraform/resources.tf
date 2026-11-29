# Sensitive-looking targets. They hold placeholder values only; IAMPath never reads secret values or objects.

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_secretsmanager_secret" "payments" {
  name                    = "${var.name}/payments/db"
  recovery_window_in_days = 0 # delete immediately on destroy
}

resource "aws_secretsmanager_secret_version" "payments" {
  secret_id     = aws_secretsmanager_secret.payments.id
  secret_string = "placeholder-not-a-real-credential"
}

resource "aws_s3_bucket" "exports" {
  bucket        = "${var.name}-exports-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ExportJobReadWrite"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.export.arn }
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = "${aws_s3_bucket.exports.arn}/*"
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.exports.arn, "${aws_s3_bucket.exports.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.exports]
}

# A key whose policy names the operator and the scanner directly and never delegates to IAM policies,
# so payments' kms:Decrypt on "*" must not be reported against it.
resource "aws_kms_key" "payments" {
  description             = "${var.name} key that ignores IAM policies"
  deletion_window_in_days = 7
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "OperatorAdministersKey"
        Effect    = "Allow"
        Principal = { AWS = data.aws_iam_session_context.current.issuer_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "ScannerReadsMetadata"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.scanner.arn }
        Action    = ["kms:DescribeKey", "kms:GetKeyPolicy"]
        Resource  = "*"
      },
    ]
  })
}
