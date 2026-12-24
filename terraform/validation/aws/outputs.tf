output "expect" {
  description = "What the AWS section of the Privileged access page should show, by checklist step."
  value = {
    "IAM users holding admin" = [aws_iam_user.admin.name, "${aws_iam_user.group_admin.name} (through group ${aws_iam_group.iam_full.name})"]
    "Admin roles without MFA" = [aws_iam_role.admin_no_mfa.name]
    "Not without MFA"         = [aws_iam_role.admin_mfa.name]
    "Another account"         = [for r in aws_iam_role.admin_other_account : "${r.name} (conditional: external id)"]
    "Not listed as admin"     = [aws_iam_role.conditional_star.name]
    "Can grant themselves admin" = [
      "${aws_iam_user.put_policy.name}: iam:putuserpolicy",
      "${aws_iam_role.attach_any.name}: iam:attach*",
      "${aws_iam_user.pass_role.name}: iam:passrole + lambda:createfunction, admin role ${aws_iam_role.lambda_admin.name}",
    ]
    "Not listed as able to grant themselves admin" = [aws_iam_role.attach_scoped.name, aws_iam_user.pass_role_conditional.name]
  }
}

output "account_id" {
  description = "The account the fixtures are in: the dashboard must be reading this one."
  value       = local.account
}
