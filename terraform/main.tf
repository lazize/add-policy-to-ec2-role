terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.8"
    }
  }

  required_version = ">= 1.5.7"
}

data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_caller_identity" "current" {}

locals {
  function_name = "AddPolicyToEC2Instance"
  partition     = data.aws_partition.current.partition
  region        = data.aws_region.current.region
  account_id    = data.aws_caller_identity.current.account_id
}

resource "aws_iam_role" "add_policy_to_ec2_instance" {
  name_prefix = "AddPolicyToEC2Instance"
  description = "Managed by update Add Policy To EC2 Instance Lambda"
  assume_role_policy = jsonencode(
    {
      "Version" : "2012-10-17",
      "Statement" : [
        {
          "Effect" : "Allow",
          "Principal" : {
            "Service" : "lambda.amazonaws.com"
          },
          "Action" : "sts:AssumeRole"
        }
      ]
    }
  )
}

# The log group is created here, so the function needs no logs:CreateLogGroup.
resource "aws_iam_role_policy" "cloudwatch_logs" {
  name = "CloudWatchLogs"
  role = aws_iam_role.add_policy_to_ec2_instance.id

  policy = jsonencode(
    {
      "Version" : "2012-10-17",
      "Statement" : [
        {
          "Effect" : "Allow",
          "Action" : [
            "logs:CreateLogStream",
            "logs:PutLogEvents"
          ],
          "Resource" : "${aws_cloudwatch_log_group.add_policy_to_ec2_instance.arn}:*"
        }
      ]
    }
  )
}

# The IAM actions use role/* and instance-profile/* by design: the function must handle any role
# attached to any EC2 instance in the account, and their names are not known in advance.
# iam:AttachRolePolicy is limited by the iam:PolicyARN condition to the two policies the function adds.
resource "aws_iam_role_policy" "iam" {
  name = "IAM"
  role = aws_iam_role.add_policy_to_ec2_instance.id

  policy = jsonencode(
    {
      "Version" : "2012-10-17",
      "Statement" : [
        {
          "Effect" : "Allow",
          "Action" : "iam:AttachRolePolicy",
          "Resource" : "arn:${local.partition}:iam::${local.account_id}:role/*",
          "Condition" : {
            "ArnEquals" : {
              # Keep this list in sync with POLICIES_TO_ADD in the Lambda code.
              # An AWS managed policy uses "aws" instead of an account ID in its ARN.
              # Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_controlling.html#access_controlling-resources
              "iam:PolicyARN" : [
                "arn:${local.partition}:iam::aws:policy/CloudWatchAgentServerPolicy",
                "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
              ]
            }
          }
        },
        {
          "Effect" : "Allow",
          "Action" : "iam:GetInstanceProfile",
          "Resource" : "arn:${local.partition}:iam::${local.account_id}:instance-profile/*"
        },
        {
          "Effect" : "Allow",
          "Action" : "iam:ListAttachedRolePolicies",
          "Resource" : "arn:${local.partition}:iam::${local.account_id}:role/*"
        }
      ]
    }
  )
}

# ec2:DescribeInstances has no resource type, so it needs Resource "*". It is limited to this Region by the ec2:Region condition.
resource "aws_iam_role_policy" "ec2" {
  name = "EC2"
  role = aws_iam_role.add_policy_to_ec2_instance.id

  policy = jsonencode(
    {
      "Version" : "2012-10-17",
      "Statement" : [
        {
          "Effect" : "Allow",
          "Action" : "ec2:DescribeInstances",
          "Resource" : "*",
          "Condition" : {
            "StringEquals" : {
              "ec2:Region" : local.region
            }
          }
        },
        {
          "Effect" : "Allow",
          "Action" : "ec2:AssociateIamInstanceProfile",
          "Resource" : "arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/*",
          "Condition" : {
            "StringEquals" : {
              "ec2:Region" : local.region
            }
          }
        },
        # iam:PassRole uses role/* because the role inside INSTANCE_PROFILE_NAME is set after deploy.
        # It can only be passed to EC2 for instances in this account and Region.
        {
          "Effect" : "Allow",
          "Action" : "iam:PassRole",
          "Resource" : "arn:${local.partition}:iam::${local.account_id}:role/*",
          "Condition" : {
            "StringEquals" : {
              "iam:PassedToService" : "ec2.amazonaws.com"
            },
            "ArnLike" : {
              "iam:AssociatedResourceARN" : [
                "arn:${local.partition}:ec2:${local.region}:${local.account_id}:instance/*"
              ]
            }
          }
        }
      ]
    }
  )
}

# Known scanner findings, accepted by design:
# - Not encrypted with a customer managed key (CKV_AWS_158): the logs hold role names, instance IDs and policy ARNs, no secrets.
#   CloudWatch Logs encrypts them at rest with a service key.
# - Retention shorter than one year (CKV_AWS_338): the logs are only for troubleshooting recent runs.
resource "aws_cloudwatch_log_group" "add_policy_to_ec2_instance" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 30
}

# Zip lambda source code.
data "archive_file" "lambda_source" {
  type        = "zip"
  output_path = "${path.module}/lambda.zip"

  source {
    filename = "add_policy_to_ec2_instance.py"
    content  = file("${path.module}/../lambda/add_policy_to_ec2_instance.py")
  }
}

resource "aws_lambda_function" "add_policy_to_ec2_instance" {
  # Known scanner findings, accepted by design:
  # - No X-Ray tracing (CKV_AWS_50): a single scheduled function with no downstream calls to trace.
  # - No dead-letter queue (CKV_AWS_116): a failed run logs the error in CloudWatch Logs, and the next run retries.
  # - Not in a VPC (CKV_AWS_117): the function only calls the EC2 and IAM APIs.
  # - Environment variables not encrypted with a customer managed key (CKV_AWS_173): they hold no secrets.
  # - No code signing (CKV_AWS_272): the code is built from this repository by Terraform.

  filename                       = data.archive_file.lambda_source.output_path
  source_code_hash               = data.archive_file.lambda_source.output_base64sha256
  function_name                  = local.function_name
  description                    = "This Lambda function, invoked by an EventBridge rule, updates IAM role with policies specified"
  role                           = aws_iam_role.add_policy_to_ec2_instance.arn
  handler                        = "add_policy_to_ec2_instance.lambda_handler"
  runtime                        = "python3.15"
  timeout                        = 300
  reserved_concurrent_executions = 2
  memory_size                    = 256
  architectures                  = ["arm64"]

  environment {
    variables = {
      LOG_LEVEL             = "INFO"
      INSTANCE_PROFILE_NAME = ""
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.add_policy_to_ec2_instance.name
  }

  # The function must not run before its role can write logs.
  depends_on = [aws_iam_role_policy.cloudwatch_logs]
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.add_policy_to_ec2_instance.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.add_policy_to_ec2_instance.arn
}

resource "aws_cloudwatch_event_rule" "add_policy_to_ec2_instance" {
  name_prefix         = "AddPolicyToEC2Instance"
  description         = "Run Lambda to add policies to EC2 instance"
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_target" "add_policy_to_ec2_instance" {
  arn  = aws_lambda_function.add_policy_to_ec2_instance.arn
  rule = aws_cloudwatch_event_rule.add_policy_to_ec2_instance.name
}

output "lambda_name" {
  value = aws_lambda_function.add_policy_to_ec2_instance.function_name
}
