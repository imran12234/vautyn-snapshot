locals {
  attribution_case_e_role_name = "${var.project}-case-e-unrelated-role-tf"
  attribution_case_e_operator  = "arn:aws:iam::623242866475:user/vautyn-operator"
}

resource "aws_iam_role" "attribution_case_e" {
  count = var.attribution_acceptance_enabled && var.attribution_case_e_enabled ? 1 : 0

  name = local.attribution_case_e_role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TrustCaseEOperator"
      Effect    = "Allow"
      Principal = { AWS = local.attribution_case_e_operator }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { Project = var.project }
}

resource "aws_iam_role_policy" "attribution_case_e_attach" {
  count = var.attribution_acceptance_enabled && var.attribution_case_e_enabled ? 1 : 0

  name = "${var.project}-case-e-attach-policy-a"
  role = aws_iam_role.attribution_case_e[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "AttachOnlyDenyPolicyAForCaseE"
      Effect   = "Allow"
      Action   = "iam:AttachRolePolicy"
      Resource = local.attribution_target_arn
      Condition = {
        ArnEquals = { "iam:PolicyARN" = local.attribution_deny_policy_arn }
      }
    }]
  })
}
