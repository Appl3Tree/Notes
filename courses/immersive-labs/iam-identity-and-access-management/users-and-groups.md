# Users and Groups

## Summary

[AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/) controls identities and permissions within AWS. The main identity types are the root account, IAM users, and IAM roles; IAM user groups simplify permission management across multiple users.

| Identity       | Purpose                                                  | Permission Model                                         |
| -------------- | -------------------------------------------------------- | -------------------------------------------------------- |
| Root account   | Owner identity created with the AWS account              | Unrestricted access to AWS services                      |
| IAM user       | Persistent identity typically representing a human user  | Created with no permissions; permissions must be granted |
| IAM role       | Temporarily assumed identity with its own permission set | Requires permission to assume the role                   |
| IAM user group | Collection of IAM users                                  | Members inherit permissions assigned to the group        |

## Root account

The root account is created when an AWS account is registered and has unrestricted access to the account.

Recommended security controls:

| Control                                                       | Security Effect                                                      |
| ------------------------------------------------------------- | -------------------------------------------------------------------- |
| Avoid routine root account use                                | Reduces exposure of the highest-privileged identity                  |
| Use an administrative IAM identity for regular administration | Makes permission management and least privilege easier               |
| Enable two-factor authentication (2FA)                        | Adds protection against credential compromise                        |
| Securely store root credentials                               | Reduces unauthorized access risk                                     |
| Protect the root account email                                | Prevents attackers from using email compromise to target the account |

## IAM users

An IAM user is a persistent AWS identity typically used by a human to access the AWS Management Console, API, or command-line interface (CLI).

Key characteristics:

* Uses a username rather than an email address.
* Belongs to an AWS account.
* Is created with **no permissions by default**.
* Can authenticate to the console with a password.
* Can use access keys for API, CLI, or Software Development Kit (SDK) access.
* Can have up to two access keys.
* Source-stated default quota: 5,000 IAM users per AWS account.
* IAM users are most appropriate when an existing identity mechanism such as OAuth or Security Assertion Markup Language (SAML) single sign-on is unavailable.

Permissions can be assigned by:

* Adding the user to an IAM user group.
* Copying permissions from another user.
* Attaching policies directly to the user.

## Managing users

IAM users are managed under **IAM → Access management → Users**.

The user list can expose information such as:

* Username
* Group membership
* Last activity
* Multi-factor authentication (MFA) status
* Password age

Selecting a user exposes additional management areas:

| Area                 | Purpose                                                                               |
| -------------------- | ------------------------------------------------------------------------------------- |
| Permissions          | View policies applied directly or inherited through group membership                  |
| Groups               | Add or remove group membership                                                        |
| Tags                 | Associate metadata that can be referenced by policies or used for bulk administration |
| Security credentials | Manage passwords, access keys, MFA, and other authentication credentials              |

## IAM roles

An IAM role provides a permission set that an authenticated IAM user can temporarily assume.

Role assumption works as follows:

1. The user authenticates with their existing IAM identity.
2. The user must have permission to assume the role.
3. A role session is established.
4. The user's existing permission set is replaced by the permissions of the assumed role for the session.
5. When the role session ends, the user's original permissions are restored.

Roles are useful for temporarily performing tasks that require a different permission set without distributing another set of long-term credentials.

## IAM user groups

IAM user groups simplify permission administration by assigning permissions to multiple IAM users from one location.

* Users inherit permissions applied to their groups.
* A user can belong to multiple groups.
* Source-stated default quota: 300 groups per AWS account.

## Policy precedence

Permissions from multiple groups combine to determine the effective permissions of an IAM user.

For example, assume `user01` belongs to both:

* `AcmeS3ReadOnly`
* `AcmeS3ReadWrite`

If one group permits S3 read operations and the other permits S3 write operations, `user01` receives the combined allowed permissions.

An **explicit deny takes precedence over an allow**.

If a policy named `deny-s3-write-access` containing an explicit deny is attached directly to `user01`, that deny overrides the write permission inherited from `AcmeS3ReadWrite`.

```
AcmeS3ReadOnly ──────┐
                     ├──> user01 ──> Combined allowed permissions
AcmeS3ReadWrite ─────┘
                           │
                           ▼
                 Explicit deny policy
                           │
                           ▼
                 Denied action remains denied
```

## Managing groups

IAM user groups are managed under **IAM → Access management → User groups**.

The group list can show:

* Group name
* Number of users
* Whether permissions are assigned
* Creation time

Selecting a group exposes:

| Area        | Purpose                       |
| ----------- | ----------------------------- |
| Users       | View, add, or remove members  |
| Permissions | View, add, or remove policies |

Group permissions can be assigned using:

* Existing IAM policies
* Inline policies created specifically for the group

## IAM access keys

[IAM access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) are long-term credentials used primarily for AWS API, CLI, and SDK authentication rather than Management Console login.

An access key consists of:

* Access key identifier
* Secret access key

The AWS CLI and SDKs use access keys to sign API requests automatically.

Typical creation workflow:

1. Open **IAM → Users**.
2. Select the intended IAM user.
3. Open **Security credentials**.
4. Select **Create access key**.
5. Select the appropriate use case, such as **Command Line Interface**.

{% hint style="warning" %}
Prefer IAM roles when long-term credentials are unnecessary. Do not embed access keys in applications or scripts, and do not share them with other users.
{% endhint %}

***
