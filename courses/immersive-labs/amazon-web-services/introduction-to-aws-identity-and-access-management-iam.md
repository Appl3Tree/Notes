# AWS: Introduction to AWS Identity and Access Management (IAM)

## What is IAM?

[AWS Identity and Access Management](https://aws.amazon.com/iam/) (IAM) is a no-cost feature of every Amazon Web Services (AWS) account, managed through the AWS Management Console. Administrators use it to control which users, roles, and services can reach which AWS services and resources.

#### The components of IAM

| Component         | Purpose                                                                                                                                        | Notes                                                                                                                                                                                                   |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Users             | Base identity in IAM. Can be granted permissions, assume roles, and call AWS services.                                                         | Created with least privilege. Exist so the root account is not used day to day. Access the AWS Command Line Interface (CLI) by default; console access requires a login profile with higher privileges. |
| Groups            | Collection of users that share a permission set.                                                                                               | Simplifies permission management across many users.                                                                                                                                                     |
| Roles             | Temporary access to AWS APIs and the console, assumed by IAM users or AWS services.                                                            | No long-term authorization is granted. Lets an Elastic Compute Cloud (EC2) instance reach resources, or lets an AWS service manage resources on the account's behalf.                                   |
| Permissions       | Define which actions an identity can perform (for example, calling an API or deleting a resource) and which resources and services it can use. | For privileged identities, also control how permissions of other identities can be changed.                                                                                                             |
| Resource policies | Attached to a resource and define who can access it and how.                                                                                   | Resource-centric: permissions are granted per resource to identities, rather than per identity to resources.                                                                                            |

#### How does IAM work?

Access to the management console and APIs is restricted by granting specific users, groups, or roles access to specific services and resources. The same access can be expressed from two directions.

| Approach       | Configured Via    | Direction              | Example                                                                                                              |
| -------------- | ----------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Identity-based | Permissions       | Identity to resources  | The `dev-team` group can access the `acmecorp-product` and `acmecorp-resources` Simple Storage Service (S3) buckets. |
| Resource-based | Resource policies | Resource to identities | The `acmecorp-product` bucket allows the `dev-team` group and the `admin01` user.                                    |

```
Identity-based (permissions)            Resource-based (resource policy)

  dev-team ──► acmecorp-product           acmecorp-product ◄── dev-team
  dev-team ──► acmecorp-resources                          ◄── admin01
```

## Features of IAM

IAM features center on identity management, so that access to AWS services and resources stays restricted to intended principals.

| Feature              | What It Does                                                                                                                                                                                                                                                   | Security Value                                                                                                                                                                              |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Managing permissions | Permissions created in the console specify allowed actions (for example, the S3 `GetObject` action), target resources (for example, specific buckets), and conditions that must be met.                                                                        | Conditions can block suspicious activity outside office hours, deny unfamiliar devices, force encrypted transit, and confirm the user authenticated with multi-factor authentication (MFA). |
| Managing users       | Create IAM users, issue security credentials, assign to groups, manage permissions.                                                                                                                                                                            | Central control of identities and their access.                                                                                                                                             |
| Managing roles       | Root or administrative users control which operations an entity (user, application, or AWS service) can perform once it assumes a role, which entities may assume it, and can create service-linked roles for services acting on the account's behalf.         | Correctly scoped roles limit lateral movement used for privilege escalation.                                                                                                                |
| Identity federation  | Existing enterprise identities (for example, Microsoft Active Directory) receive federated access, and group policies carry over.                                                                                                                              | No need to create a separate IAM user per identity.                                                                                                                                         |
| IAM Access Analyzer  | Continuously monitors resource policy and entity permission changes to find resources reachable from outside the AWS account, including through roles or federated access. Also flags users or roles that have not used a resource or service for a long time. | Confirms resources are only accessible to intended principals and supports least privilege by exposing unused access.                                                                       |

#### Permission conditions

| Condition Type      | Example Condition Key        | Prevents                                              |
| ------------------- | ---------------------------- | ----------------------------------------------------- |
| Time of day         | `aws:CurrentTime`            | Access outside office hours                           |
| Source IP address   | `aws:SourceIp`               | Access from unfamiliar devices or networks            |
| Encrypted transport | `aws:SecureTransport`        | Unencrypted data in transit                           |
| MFA login           | `aws:MultiFactorAuthPresent` | Access by sessions that did not authenticate with MFA |

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::acmecorp-product/*",
      "Condition": {
        "IpAddress": { "aws:SourceIp": "203.0.113.0/24" },
        "Bool": {
          "aws:MultiFactorAuthPresent": "true",
          "aws:SecureTransport": "true"
        }
      }
    }
  ]
}
```

***
