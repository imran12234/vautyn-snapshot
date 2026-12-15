locals {
  attribution_target_name        = "${var.project}-attribution-target-tf"
  attribution_deny_policy_name   = "${var.project}-attribution-deny-only"
  attribution_deny_policy_b_name = "${var.project}-attribution-deny-only-b"
  iam_arn_prefix = (
    "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}"
  )
  attribution_target_arn        = "${local.iam_arn_prefix}:role/${local.attribution_target_name}"
  attribution_deny_policy_arn   = "${local.iam_arn_prefix}:policy/${local.attribution_deny_policy_name}"
  attribution_deny_policy_b_arn = "${local.iam_arn_prefix}:policy/${local.attribution_deny_policy_b_name}"
  never_assumable_role_arn      = "${local.iam_arn_prefix}:role/${var.project}-never-assumable"
}

resource "aws_iam_role" "attribution_target" {
  count = var.attribution_acceptance_enabled ? 1 : 0

  name = local.attribution_target_name

  # Allow is present only to satisfy IAM's trust-policy shape. The principal
  # condition names a role that this stack never creates, so the trust is not
  # usable.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "UnusableTrust"
      Effect    = "Allow"
      Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "aws:PrincipalArn" = local.never_assumable_role_arn
        }
      }
    }]
  })

  tags = { Project = var.project }
}

resource "aws_iam_policy" "attribution_deny_only" {
  count = var.attribution_acceptance_enabled ? 1 : 0

  name        = local.attribution_deny_policy_name
  description = "Explicit deny only. Grants no access. Used for positive CloudTrail attribution."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ExplicitDenyAll"
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })

  tags = { Project = var.project }
}

resource "aws_iam_policy" "attribution_deny_only_b" {
  count = var.attribution_acceptance_enabled && var.attribution_case_b_enabled ? 1 : 0

  name        = local.attribution_deny_policy_b_name
  description = "Second explicit deny-only policy for Part 6 Case B. Grants no access. Not in the operator boundary allowlist."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ExplicitDenyAll"
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })

  tags = { Project = var.project }
}

data "aws_iam_policy_document" "agent_attribution_attach" {
  count = var.attribution_acceptance_enabled ? 1 : 0

  # Known constructed ARNs keep this document evaluable at plan time.
  # Do not depends_on policy B here: that defers the data-source read
  # until apply and makes the future grant unknown again.
  statement {
    sid     = "AttachExactDenyOnlyPolicy"
    effect  = "Allow"
    actions = ["iam:AttachRolePolicy"]
    resources = [
      local.attribution_target_arn,
    ]

    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values = concat(
        [local.attribution_deny_policy_arn],
        var.attribution_case_b_enabled ? [local.attribution_deny_policy_b_arn] : []
      )
    }
  }
}

resource "aws_iam_role_policy" "agent_attribution_attach" {
  count = var.attribution_acceptance_enabled ? 1 : 0

  # Create policy B before applying the scoped grant. The grant document
  # itself stays known from constructed ARNs during planning.
  depends_on = [
    aws_iam_role.attribution_target,
    aws_iam_policy.attribution_deny_only,
    aws_iam_policy.attribution_deny_only_b,
  ]

  name   = "${var.project}-attribution-attach"
  role   = aws_iam_role.agent.id
  policy = data.aws_iam_policy_document.agent_attribution_attach[0].json
}

output "attribution_acceptance_enabled" {
  value = var.attribution_acceptance_enabled
}

output "attribution_target_role_name" {
  value = var.attribution_acceptance_enabled ? aws_iam_role.attribution_target[0].name : null
}

output "attribution_target_role_arn" {
  value = var.attribution_acceptance_enabled ? aws_iam_role.attribution_target[0].arn : null
}

output "attribution_deny_only_policy_arn" {
  value = var.attribution_acceptance_enabled ? aws_iam_policy.attribution_deny_only[0].arn : null
}

output "attribution_case_b_enabled" {
  value = var.attribution_case_b_enabled
}

output "attribution_deny_only_b_policy_arn" {
  value = (
    var.attribution_acceptance_enabled && var.attribution_case_b_enabled
    ? aws_iam_policy.attribution_deny_only_b[0].arn
    : null
  )
}
