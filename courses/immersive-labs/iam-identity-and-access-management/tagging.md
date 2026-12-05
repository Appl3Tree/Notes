# Tagging

## Summary

[AWS](https://aws.amazon.com/) tags are user-defined key-value metadata attached to resources. Tags support resource organization, automation, compliance workflows, and fine-grained [Identity and Access Management (IAM)](https://aws.amazon.com/iam/) authorization through attribute-based access control (ABAC).

## Prerequisites

| Capability             | Required Condition                                               | Why It Matters                                |
| ---------------------- | ---------------------------------------------------------------- | --------------------------------------------- |
| AWS Management Console | Basic navigation knowledge                                       | Required to locate and modify resource tags   |
| IAM users and policies | Understand identities, actions, resources, and policy conditions | Required to implement tag-based authorization |

## Tags

AWS tags associate metadata with resources as key-value pairs.

Example:

`compliance:hipaa`

A tagging strategy can classify resources for access control, automation, compliance, backup selection, and operational management.

| Category   | Purpose                                            | Example                                         |
| ---------- | -------------------------------------------------- | ----------------------------------------------- |
| Technical  | Describe deployment or software characteristics    | `environment:dev`, `version:1.2.3`              |
| Automation | Control automated processing or lifecycle behavior | `time:<value>`, `opt-out:<value>`               |
| Business   | Associate resources with organizational context    | `project:<value>`, `customer:<value>`           |
| Security   | Classify resources by protection requirements      | `confidentiality:<value>`, `compliance:<value>` |

Tags can support:

* IAM policy conditions for fine-grained authorization.
* Selecting resources for compliance or backup workflows.
* Controlling automated build and deployment pipelines.
* Grouping resources without enumerating every individual resource.

## Tagging resources

Tagging behavior varies by AWS service and resource type.

Tags can generally be assigned:

* During resource creation.
* From the resource's configuration page.
* Through the AWS Command Line Interface (CLI).
* Through an AWS Software Development Kit (SDK).

The source specifies a maximum of **50 custom tags per resource**.

Each tag contains:

* **Key:** required identifier.
* **Value:** optional associated value.

## Using tags

How tags are consumed depends on the AWS service. They can drive mechanisms such as Amazon S3 replication rules, automation, resource selection, and IAM authorization.

## IAM tagging

IAM tag-based authorization uses policy `Condition` elements to implement **attribute-based access control (ABAC)**. Instead of listing every resource explicitly, policies can make authorization decisions from tags attached to resources, principals, or requests.

The source describes four tag-based control patterns:

| Control                              | Condition Key                 | Evaluates                                    |
| ------------------------------------ | ----------------------------- | -------------------------------------------- |
| Resource-based                       | `aws:ResourceTag/<key-name>`  | Tags already attached to the target resource |
| Principal-based                      | `aws:PrincipalTag/<key-name>` | Tags attached to the requesting principal    |
| Request-based, value matters         | `aws:RequestTag/<key-name>`   | Tag key and value supplied in the request    |
| Request-based, value does not matter | `aws:TagKeys`                 | Tag keys supplied in the request             |

Some services may require a service-specific resource tag condition key instead of the global `aws:ResourceTag/<key-name>` form.

#### Resource-based

`aws:ResourceTag/<key-name>` restricts an operation based on tags already attached to the target resource.

This policy allows deletion of IAM users only when the target user has `userType=temporary`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VisualEditor0",
      "Effect": "Allow",
      "Action": "iam:DeleteUser",
      "Resource": "arn:aws:iam::111122223333:user/*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/userType": "temporary"
        }
      }
    }
  ]
}
```

The effective authorization condition is:

```
iam:DeleteUser request
        │
        ▼
Target IAM user
        │
        ├── userType = temporary ──> Allow applies
        │
        └── Other/missing value ───> Allow does not apply
```

#### Principal-based

`aws:PrincipalTag/<key-name>` allows authorization to depend on metadata attached to the requesting identity.

A common ABAC pattern requires a principal's attribute to match the corresponding resource attribute.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VisualEditor0",
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/location": "${aws:PrincipalTag/location}"
        }
      }
    }
  ]
}
```

The policy dynamically compares:

```
Principal tag                      Resource tag
location=europe ────────────────> location=europe
                     Match
                       │
                       ▼
                Allow applies
```

This avoids separate policy statements for every location value. A principal tagged `location=europe`, for example, can match resources tagged `location=europe`, while another principal can use a different value under the same policy.

#### Request-based (tag value matters)

`aws:RequestTag/<key-name>` evaluates tags supplied as part of an API request. It can restrict which values a caller is allowed to assign.

This policy permits `iam:TagUser` only when the requested `userType` value is one of three approved values:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VisualEditor0",
      "Effect": "Allow",
      "Action": "iam:TagUser",
      "Resource": "arn:aws:iam::111122223333:user/*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/userType": [
            "admin",
            "standard",
            "temporary"
          ]
        }
      }
    }
  ]
}
```

| Requested Tag        | Result                         |
| -------------------- | ------------------------------ |
| `userType=admin`     | Allow condition matches        |
| `userType=standard`  | Allow condition matches        |
| `userType=temporary` | Allow condition matches        |
| `userType=<other>`   | Allow condition does not match |

#### Request-based (tag value doesn’t matter)

`aws:TagKeys` evaluates which tag keys are included in a request without depending on their values.

Because a request can contain multiple tags, set operators such as `ForAllValues` can evaluate the complete collection.

This policy allows `iam:UntagUser` only when all requested tag keys are different from `team`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VisualEditor0",
      "Effect": "Allow",
      "Action": "iam:UntagUser",
      "Resource": "*",
      "Condition": {
        "ForAllValues:StringNotEquals": {
          "aws:TagKeys": "team"
        }
      }
    }
  ]
}
```

The effect is to prevent this `Allow` statement from authorizing removal of the `team` tag.

| Untag Request               | Condition      |
| --------------------------- | -------------- |
| Remove `project`            | Matches        |
| Remove `location`           | Matches        |
| Remove `team`               | Does not match |
| Remove `project` and `team` | Does not match |

The source states that IAM tagging is limited to users and policies rather than roles or groups. Tag-based condition keys can still be combined in IAM policies to implement granular authorization across AWS resources.

***
