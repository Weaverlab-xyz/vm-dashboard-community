# Validation fixtures

Test identities for the Privileged access steps of the
[preview validation checklist](../../docs/preview/validation.md). Each folder makes what one
section's *Set up* line asks for, and its `expect` output says what the page should then
show. Nothing here is used by the dashboard itself, and none of it is in the image.

| Folder | Checklist section | Needs |
|---|---|---|
| `aws/` | Privileged access: AWS | A sandbox account. To apply: an identity that can create IAM users, groups, roles and policies (`IAMFullAccess` covers it) |
| `gcp/` | Privileged access: GCP | A test project, a test person and a test group. To apply: Owner on the project covers it (it enables two APIs, creates service accounts, custom roles and a PAM entitlement, and sets IAM) |
| `entra/` | Privileged access: Entra ID | A test tenant with Entra ID P2 (or a trial) and security defaults off, and a test person who can sign in. To apply: an admin who can create users, apps, role assignments and Conditional Access policies (Global Administrator covers it) |

**Use a sandbox.** These make real admin grants: admin roles anyone in the AWS account may
assume, an Owner service account, a permanent Global Administrator. They are built to be
unusable where they can be (no access keys, no passwords anyone knows, disabled users, a
Conditional Access policy that applies only to the users made here), but they are still
the findings the page is meant to catch.

## Run

```powershell
cd terraform/validation/aws          # or gcp, entra
terraform init
terraform apply                      # gcp and entra ask for their variables
terraform output expect              # what the page should show
# ... work through the checklist section ...
terraform destroy
```

Every name starts with `vmdv-` (`-var prefix=...` to change it). On AWS every resource is
also tagged `vmdv-fixture`, and `vmdv-step` names its checklist step.

## What each one leaves to you

- **AWS:** set `other_account_id` for the cross-account role; without it that role is left out.
  The "Then" step that scopes a policy to `role/app-*` is already there (`vmdv-attach-scoped`).
- **GCP:** the Compute Engine default service account's Editor grant is not made here; it
  exists when the Compute API was first enabled. For the *downloaded key* check, make a
  certificate and pass it, so the private key never reaches Terraform state:

  ```bash
  openssl req -x509 -nodes -newkey rsa:2048 -days 7 -subj "/CN=vmdv" \
    -keyout vmdv-key.pem -out vmdv-cert.pem
  terraform apply -var sa_public_key_file=vmdv-cert.pem
  ```

  `include_public_binding=true` adds the `allUsers` binding; remove it straight after.
  The PAM entitlement is made eligible for `test_group`; request it as one of its members
  and approve as `pam_approver`. Disabling the PAM API for the last step is left to you
  (`destroy` leaves the APIs enabled).
- **Entra:** the eligible person activates their role themselves, in the Entra admin
  center. The two users made here are disabled, and their random passwords are only in
  Terraform state: keep that state local and destroy it with the fixtures.
- **Entitle and Insights:** not here. Their set-up is requests and approvals inside those
  products.

## Tests

`terraform test` in each folder runs against mocked providers: no credentials and no cloud
calls. CI runs them with `terraform validate` (`scripts/ci/terraform_validate.sh`).
