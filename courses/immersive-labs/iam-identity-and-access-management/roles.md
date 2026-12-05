# Roles

## Summary

[AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/) roles provide temporary, centrally controlled access to AWS resources for users, applications, AWS services, federated identities, and external accounts. Roles support delegated access without distributing long-term privileged credentials.

## Roles

An IAM role is a shared AWS identity with a defined permission set. An authorized principal **assumes** the role and receives temporary credentials for a **role session**.

Key characteristics:

* Roles do not have passwords or long-term access keys.
* Role sessions can last up to 12 hours, subject to configured limits.
* Temporary credentials expire when the role session ends.
* Active sessions can be revoked, forcing affected principals to reauthenticate and obtain new credentials.
* When a principal assumes a role, the role's permissions replace the principal's original permissions for the session.
* Original permissions return when the role session expires or the principal exits the role.

```
Authenticated principal
        │
        │ Assume role
        ▼
   IAM role session
        │
        ├── Temporary credentials
        └── Role permission set
        │
        │ Session ends
        ▼
Original principal permissions
```

IAM global condition keys can further restrict role assumption.

| Restriction                       | Purpose                                                              |
| --------------------------------- | -------------------------------------------------------------------- |
| Time of day                       | Allow role assumption only during approved periods                   |
| Multi-factor authentication (MFA) | Require MFA before the role can be assumed                           |
| Source IP range                   | Restrict assumption to approved networks such as corporate IP ranges |

Roles can be assumed by:

* IAM users
* AWS services
* Federated OpenID Connect identities
* Security Assertion Markup Language (SAML) identities
* Other IAM roles
* Principals in other AWS accounts

An IAM role uses two distinct policy types:

| Policy Type       | Purpose                                           |
| ----------------- | ------------------------------------------------- |
| Trust policy      | Defines **who** can assume the role               |
| Permission policy | Defines **what the role can do** after assumption |

The trust policy is required. Permission policies can be attached or inline policies.

Roles are useful for delegation because temporary credentials avoid hardcoding or distributing privileged long-term credentials.

## Delegation

Delegation grants another identity access to resources by establishing a trust relationship through an IAM role.

A role trust policy identifies the trusted **principal** and permits role assumption through AWS Security Token Service (STS).

Example trust policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:user/user01"
      },
      "Action": "sts:AssumeRole",
      "Condition": {}
    }
  ]
}
```

This policy trusts `user01` in account `123456789012` to assume the role.

A trusted principal can be:

* An IAM user
* An IAM role
* An AWS account
* An AWS service
* An OpenID Connect identity
* A SAML identity

**Role chaining** occurs when an assumed IAM role assumes another role. A chained role session is limited to one hour.

```
IAM user
   │
   ▼
Role A
   │
   │ sts:AssumeRole
   ▼
Role B
   │
   └── Maximum chained session: 1 hour
```

A trust relationship can be scoped to an AWS account or to a specific principal.

Account-level principal:

```
arn:aws:iam::123456789012:root
```

Specific user principal:

```
arn:aws:iam::123456789012:user/user01
```

The required `sts:AssumeRole` permissions depend on the account relationship and how the trust policy identifies the principal.

| Trust Context                         | Trust Policy                                          | Identity-Based `sts:AssumeRole` Required |
| ------------------------------------- | ----------------------------------------------------- | ---------------------------------------- |
| Same account, account-level principal | Trusts account ID or `arn:aws:iam::<account-id>:root` | Yes                                      |
| Same account, specific user ARN       | Trusts the exact user                                 | No                                       |
| Same account, specific role ARN       | Trusts the exact role                                 | No                                       |
| Different AWS account                 | Trusts external account, user, or role                | Yes                                      |

For same-account access through an account-level principal, both sides are required:

```
Role trust policy
    │
    └── Trusts source AWS account

Source user or role policy
    │
    └── Allows sts:AssumeRole on target role
```

When the trust policy directly names a same-account user or role ARN, the trust policy acts as the resource-based authorization for role assumption, so a separate identity policy granting `sts:AssumeRole` is not required.

For cross-account delegation, the external user or role must also have an identity-based policy permitting `sts:AssumeRole`.

{% hint style="warning" %}
Broad trust relationships can create privilege escalation paths. Scope trust to specific users or roles instead of entire AWS accounts when narrower delegation is possible.
{% endhint %}

## Creating a role

IAM roles can be created through **IAM → Roles → Create role**.

Role names have two important constraints:

* A role name cannot be changed after creation. Renaming requires deleting and recreating the role and its associations.
* Role names are case-insensitive, so `AcmeRole` and `ACMEROLE` are interpreted as the same name.

The AWS console provides several trusted entity types:

| Trusted Entity      | Use                                                     |
| ------------------- | ------------------------------------------------------- |
| AWS service         | Trust an AWS service such as EC2 or Lambda              |
| AWS account         | Trust another AWS account using its 12-digit account ID |
| Web identity        | Trust an OpenID Connect identity provider               |
| SAML 2.0 federation | Trust a configured SAML identity provider               |
| Custom trust policy | Define the trust relationship directly in JSON          |

When **AWS account** is selected, the console accepts an account ID rather than a specific IAM user or role ARN.

To narrow the trust relationship after creation:

1. Create the role using the required account-level trust.
2. Open the created role.
3. Edit its trust relationship.
4. Replace or refine the principal to specific IAM users or roles.

Alternatively, select **Custom trust policy** during creation and define the required principals directly.

The principal must refer to an existing identity.

The source specifies that a wildcard `*` cannot be used to define the principal directly. An account root ARN or account ID can instead trust principals from an entire account:

```
arn:aws:iam::<account-id>:root
```

## Assuming a role – console

An IAM user authorized to assume a role can switch to it through the AWS Management Console.

1. Open the username menu.
2. Select **Switch role**.
3. Enter the target account's:
   * 12-digit account ID or account alias
   * role name
4. Switch to the role.
5. Perform actions using the role's temporary permission set.
6. Select **Switch back** to end the role session and restore the original user's permissions.

While the role is active, the original user remains the signed-in identity, but actions use the assumed role's permissions.

| Session                             | Default Duration |
| ----------------------------------- | ---------------: |
| AWS Management Console role session |           1 hour |
| IAM user session                    |         12 hours |

***
