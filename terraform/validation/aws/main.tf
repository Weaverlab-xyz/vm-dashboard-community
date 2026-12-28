# Test identities for the "Privileged access: AWS" steps of docs/preview/validation.md.
#
# Apply in a sandbox account only: this creates admin roles any principal in the account
# may assume, and users that can make themselves admin. No access key, password or login
# profile is created, so nothing here can sign in. `terraform destroy` removes it all.
#
# Every resource is named <prefix>-... and tagged vmdv-step with the checklist step it
# is for. The `expect` output lists what the page should show.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = { "vmdv-fixture" = var.prefix }
  }
}

data "aws_caller_identity" "me" {}

locals {
  account = data.aws_caller_identity.me.account_id
  root    = "arn:aws:iam::${local.account}:root"
  admin   = "arn:aws:iam::aws:policy/AdministratorAccess"

  trust_root = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = local.root } }]
  })
  trust_root_mfa = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRole", Principal = { AWS = local.root }
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
  trust_lambda = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

# ── Admin users ───────────────────────────────────────────────────────────────

resource "aws_iam_user" "admin" {
  name = "${var.prefix}-admin-user"
  tags = { "vmdv-step" = "aws: IAM users holding admin" }
}

resource "aws_iam_user_policy_attachment" "admin" {
  user       = aws_iam_user.admin.name
  policy_arn = local.admin
}

resource "aws_iam_group" "iam_full" {
  name = "${var.prefix}-iam-full"
}

resource "aws_iam_group_policy_attachment" "iam_full" {
  group      = aws_iam_group.iam_full.name
  policy_arn = "arn:aws:iam::aws:policy/IAMFullAccess"
}

resource "aws_iam_user" "group_admin" {
  name = "${var.prefix}-group-admin"
  tags = { "vmdv-step" = "aws: IAM users holding admin, through group" }
}

resource "aws_iam_user_group_membership" "group_admin" {
  user   = aws_iam_user.group_admin.name
  groups = [aws_iam_group.iam_full.name]
}

# ── Admin roles and who may assume them ───────────────────────────────────────

resource "aws_iam_role" "admin_no_mfa" {
  name               = "${var.prefix}-admin-no-mfa"
  assume_role_policy = local.trust_root
  tags               = { "vmdv-step" = "aws: admin role without MFA" }
}

resource "aws_iam_role_policy_attachment" "admin_no_mfa" {
  role       = aws_iam_role.admin_no_mfa.name
  policy_arn = local.admin
}

resource "aws_iam_role" "admin_mfa" {
  name               = "${var.prefix}-admin-mfa"
  assume_role_policy = local.trust_root_mfa
  tags               = { "vmdv-step" = "aws: admin role requiring MFA (not listed as without MFA)" }
}

resource "aws_iam_role_policy_attachment" "admin_mfa" {
  role       = aws_iam_role.admin_mfa.name
  policy_arn = local.admin
}

resource "aws_iam_role" "admin_other_account" {
  count = var.other_account_id == "" ? 0 : 1
  name  = "${var.prefix}-admin-other-account"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRole"
      Principal = { AWS = "arn:aws:iam::${var.other_account_id}:root" }
      Condition = { StringEquals = { "sts:ExternalId" = "${var.prefix}-validation" } }
    }]
  })
  tags = { "vmdv-step" = "aws: admin role another account can assume" }
}

resource "aws_iam_role_policy_attachment" "admin_other_account" {
  count      = length(aws_iam_role.admin_other_account)
  role       = aws_iam_role.admin_other_account[count.index].name
  policy_arn = local.admin
}

resource "aws_iam_role" "conditional_star" {
  name               = "${var.prefix}-conditional-star"
  assume_role_policy = local.trust_root_mfa
  tags               = { "vmdv-step" = "aws: conditional Allow * (not listed)" }
}

# ── Can grant themselves admin ────────────────────────────────────────────────

resource "aws_iam_role_policy" "conditional_star" {
  name = "conditional-star"
  role = aws_iam_role.conditional_star.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "*", Resource = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
    }]
  })
}

resource "aws_iam_user" "put_policy" {
  name = "${var.prefix}-put-user-policy"
  tags = { "vmdv-step" = "aws: can grant themselves admin" }
}

resource "aws_iam_user_policy" "put_policy" {
  name = "self-grant"
  user = aws_iam_user.put_policy.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PutUserPolicy", Resource = "*" }]
  })
}

resource "aws_iam_policy" "attach_any" {
  name = "${var.prefix}-attach-any"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:Attach*", Resource = "*" }]
  })
}

resource "aws_iam_role" "attach_any" {
  name               = "${var.prefix}-attach-any"
  assume_role_policy = local.trust_root_mfa
  tags               = { "vmdv-step" = "aws: can grant themselves admin" }
}

# Scoped to role/app-*: not counted.

resource "aws_iam_role_policy_attachment" "attach_any" {
  role       = aws_iam_role.attach_any.name
  policy_arn = aws_iam_policy.attach_any.arn
}

resource "aws_iam_role" "attach_scoped" {
  name               = "${var.prefix}-attach-scoped"
  assume_role_policy = local.trust_root_mfa
  tags               = { "vmdv-step" = "aws: can grant themselves admin, scoped (not listed)" }
}

# ── iam:PassRole with a launch ────────────────────────────────────────────────

resource "aws_iam_role_policy" "attach_scoped" {
  name = "scoped"
  role = aws_iam_role.attach_scoped.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:AttachRolePolicy", Resource = "arn:aws:iam::${local.account}:role/app-*" }]
  })
}

resource "aws_iam_role" "lambda_admin" {
  name               = "${var.prefix}-lambda-admin"
  assume_role_policy = local.trust_lambda
  tags               = { "vmdv-step" = "aws: admin role a Lambda function can run as" }
}

resource "aws_iam_role_policy_attachment" "lambda_admin" {
  role       = aws_iam_role.lambda_admin.name
  policy_arn = local.admin
}

resource "aws_iam_user" "pass_role" {
  name = "${var.prefix}-pass-role"
  tags = { "vmdv-step" = "aws: can grant themselves admin, iam:PassRole" }
}

resource "aws_iam_user_policy" "pass_role" {
  name = "deploy"
  user = aws_iam_user.pass_role.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PassRole", Resource = "*" },
      { Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" },
    ]
  })
}

# The same with iam:PassedToService on the pass: not counted.
resource "aws_iam_user" "pass_role_conditional" {
  name = "${var.prefix}-pass-role-conditional"
  tags = { "vmdv-step" = "aws: iam:PassRole with a condition (not listed)" }
}

resource "aws_iam_user_policy" "pass_role_conditional" {
  name = "deploy"
  user = aws_iam_user.pass_role_conditional.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow", Action = "iam:PassRole", Resource = "*"
        Condition = { StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" } }
      },
      { Effect = "Allow", Action = "lambda:CreateFunction", Resource = "*" },
    ]
  })
}
