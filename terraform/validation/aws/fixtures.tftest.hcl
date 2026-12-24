# `terraform test`: no credentials, no AWS calls. The provider is mocked, so this checks
# that the fixtures and their expect output evaluate, with and without the cross-account role.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/vmdv-attach-any" }
  }
}

run "defaults" {
  command = apply

  assert {
    condition     = output.expect["Another account"] == []
    error_message = "No other_account_id: no cross-account role."
  }
  assert {
    condition     = contains(output.expect["Can grant themselves admin"], "vmdv-pass-role: iam:passrole + lambda:createfunction, admin role vmdv-lambda-admin")
    error_message = "The PassRole user is expected under Can grant themselves admin."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.attach_scoped.policy).Statement[0].Resource == "arn:aws:iam::111111111111:role/app-*"
    error_message = "The scoped role's policy names this account."
  }
  # The "not listed" fixtures are only tests while they keep what keeps them off the page.
  assert {
    condition     = jsondecode(aws_iam_user_policy.pass_role_conditional.policy).Statement[0].Condition.StringEquals["iam:PassedToService"] == "lambda.amazonaws.com"
    error_message = "The conditional PassRole user's pass carries iam:PassedToService."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.conditional_star.policy).Statement[0].Action == "*" && can(jsondecode(aws_iam_role_policy.conditional_star.policy).Statement[0].Condition)
    error_message = "The conditional Allow * role's statement has a condition."
  }
  assert {
    condition     = can(jsondecode(aws_iam_role.admin_mfa.assume_role_policy).Statement[0].Condition.Bool["aws:MultiFactorAuthPresent"]) && !can(jsondecode(aws_iam_role.admin_no_mfa.assume_role_policy).Statement[0].Condition)
    error_message = "One admin role requires MFA and the other does not."
  }
  assert {
    condition     = jsondecode(aws_iam_role.lambda_admin.assume_role_policy).Statement[0].Principal.Service == "lambda.amazonaws.com"
    error_message = "The PassRole target trusts Lambda, the service the user can launch."
  }
  assert {
    condition     = aws_iam_user.admin.tags["vmdv-step"] == "aws: IAM users holding admin"
    error_message = "Fixtures carry the checklist step."
  }
}

run "cross_account" {
  command = apply
  variables {
    other_account_id = "222222222222"
    prefix           = "t1"
  }

  assert {
    condition     = output.expect["Another account"] == ["t1-admin-other-account (conditional: external id)"]
    error_message = "With other_account_id, the cross-account role is made."
  }
  assert {
    condition     = jsondecode(aws_iam_role.admin_other_account[0].assume_role_policy).Statement[0].Principal.AWS == "arn:aws:iam::222222222222:root"
    error_message = "The cross-account role trusts the other account."
  }
}

run "bad_account_id" {
  command = plan
  variables {
    other_account_id = "12345"
  }
  expect_failures = [var.other_account_id]
}
