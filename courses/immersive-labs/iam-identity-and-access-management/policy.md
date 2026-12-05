# Policy

## Summary

[AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/) policies define which actions an identity may perform against AWS resources. Policies combine actions, resource scope, and an allow or deny effect.

## Resources

AWS services contain individual resources. For example, Amazon EC2 can involve instances, Elastic Block Store (EBS) volumes, and security groups. Console workflows may create related resources automatically, while API or infrastructure as code (IaC) workflows may require explicit provisioning.

AWS resources are identified with **Amazon Resource Names (ARNs)**.

```
arn:<partition>:<service>:<region>:<account-id>:<resource-id>
arn:<partition>:<service>:<region>:<account-id>:<resource-type>/<resource-id>
```

Common ARN components:

| Component       | Purpose                                          |
| --------------- | ------------------------------------------------ |
| `partition`     | AWS partition containing the resource            |
| `service`       | AWS service namespace                            |
| `region`        | Region containing the resource, when applicable  |
| `account-id`    | AWS account owning the resource, when applicable |
| `resource-id`   | Service-specific resource identifier             |
| `resource-type` | Optional service-specific resource category      |

The normal AWS partition is `aws`; China and AWS GovCloud use different partitions.

Example ARNs:

```
arn:aws:s3:::acmecorp-data-bucket
arn:aws:iam::111122223333:policy/AcmePolicy
```

Policies can reference one or more resource ARNs to restrict permissions to specific resources.

Amazon S3 bucket ARNs omit the Region and account ID because bucket names are globally unique.

## Actions

IAM actions identify operations that can be allowed or denied. Actions are service-specific and normally apply only to compatible resource types.

General action structure:

```
<service prefix>:<verb><resource>
```

For example:

```
ec2:StartInstances
```

`ec2:StartInstances` applies to EC2 instances, not unrelated EC2 resource types such as Elastic IP addresses.

Fine-grained IAM permissions depend on selecting the specific actions required for a task.

## Wildcards

The `*` wildcard can broaden action or resource matching. Wildcards simplify policies but can easily expand privileges beyond what is required.

Given these EC2 actions:

```
ec2:DeleteFleets
ec2:DeleteFlowLogs
ec2:DeleteFpgaImage
```

Match actions beginning with `DeleteF`:

```
ec2:DeleteF*
```

Match EC2 actions containing `Fleet`:

```
ec2:*Fleet*
```

Allow every EC2 action:

```
ec2:*
```

Wildcards can also broaden resource scope.

Every IAM user in an example account:

```
arn:aws:iam::111122223333:user/*
```

S3 buckets whose names contain `prod`:

```
arn:aws:s3:::*prod*
```

A resource definition is required in a policy statement. `Resource: "*"` targets all resources supported by the specified action.

{% hint style="warning" %}
Use wildcards conservatively. Broad values such as `ec2:*` or `"Resource": "*"` can violate least privilege by granting access beyond the intended task. Prefer explicit actions and narrowly scoped resource ARNs when possible.
{% endhint %}

## Policies

IAM policies are JSON documents that associate permissions with identities such as users, groups, or roles. A policy contains one or more statements defining actions, resources, and whether access is allowed or denied.

Core policy elements:

| Element       | Purpose                                                                      |
| ------------- | ---------------------------------------------------------------------------- |
| `Version`     | Identifies the policy language version                                       |
| `Statement`   | Contains one or more permission statements                                   |
| `Sid`         | Optional statement identifier                                                |
| `Effect`      | Specifies `Allow` or `Deny`                                                  |
| `Action`      | Specifies affected AWS operations                                            |
| `Resource`    | Specifies resources to which the statement applies                           |
| `NotResource` | Alternative to `Resource` that defines resources excluded from the statement |

Example policy with an EC2 allow statement and a Lambda deny statement:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowInstanceLifecycle",
      "Effect": "Allow",
      "Resource": "*",
      "Action": [
        "ec2:RebootInstances",
        "ec2:StopInstances",
        "ec2:TerminateInstances"
      ]
    },
    {
      "Sid": "DenyLambdaOperations",
      "Effect": "Deny",
      "Action": "lambda:*",
      "Resource": "*"
    }
  ]
}
```

The EC2 statement permits the listed lifecycle operations across the applicable EC2 resources. The Lambda statement explicitly denies every Lambda action.

{% hint style="info" %}
The surrounding source description also mentions permission to start instances, but the shown policy does not contain `ec2:StartInstances`. The effective permissions of the example therefore follow the actions actually present in the JSON.
{% endhint %}

Except for the AWS root account, requests are implicitly denied unless an applicable policy allows them.

When permissions conflict:

```
Implicit deny
    │
    ├── No applicable Allow ──> Denied
    │
    └── Applicable Allow
            │
            ├── No explicit Deny ──> Allowed
            │
            └── Explicit Deny ─────> Denied
```

An **explicit `Deny` overrides a conflicting `Allow`**.

## Policy creation

IAM policies can be created from the AWS Management Console using either the visual policy editor or direct JSON.

1. Open **IAM**.
2. Select **Policies**.
3. Select **Create policy**.
4. Define permissions with either:
   * the visual editor, which generates the JSON policy; or
   * the JSON editor, where the policy document is entered directly.
5. Review the actions, resources, and effects before creating and attaching the policy.

***
