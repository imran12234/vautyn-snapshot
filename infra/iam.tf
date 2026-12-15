data "aws_caller_identity" "current" {}

resource "aws_iam_role" "agent" {
  name = "${var.project}-agent-role-tf"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = data.aws_caller_identity.current.arn }
      Action    = ["sts:AssumeRole", "sts:SetSourceIdentity"]
    }]
  })

  tags = { Project = var.project }
}

resource "aws_iam_role" "spike_target" {
  name = "${var.project}-spike-target-tf"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = data.aws_caller_identity.current.arn }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = { Project = var.project }
}

output "agent_role_arn" {
  value = aws_iam_role.agent.arn
}
