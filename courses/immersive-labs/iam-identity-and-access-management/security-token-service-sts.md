# Security Token Service (STS)

## What is STS?

AWS Security Token Service (STS) issues short-lived credentials for assuming Identity and Access Management (IAM) roles, so applications and users do not need long-term credentials hardcoded. The [STS API](https://docs.aws.amazon.com/STS/latest/APIReference/welcome.html) has global and regional endpoints and is supported by the AWS SDKs and CLI, but it can also be queried manually. A successful call creates a temporary session, typically one hour long, and returns credentials to the caller.

| API Call             | Purpose                                                                         |
| -------------------- | ------------------------------------------------------------------------------- |
| `AssumeRole`         | Returns temporary credentials for an IAM role                                   |
| `GetSessionToken`    | Returns temporary credentials for an existing IAM user                          |
| `GetFederationToken` | Returns temporary credentials for a federated user via a custom identity broker |

#### Session Policies

A session policy is passed in the `Policy` or `PolicyArns` request parameters when creating a session. Effective permissions are the intersection of the session policy and the identity-based policy. An action must be allowed by both.

| Policy                    | Allowed Actions                                          |
| ------------------------- | -------------------------------------------------------- |
| Session policy            | `s3:GetObject`, `s3:PutObject`, `ec2:RunInstances`       |
| Identity-based policy     | `lambda:InvokeFunction`, `s3:PutObject`, `iam:ListRoles` |
| **Effective permissions** | `s3:PutObject`                                           |

## Security benefits of STS

Short-lived STS credentials reduce the exposure window if a user or application is compromised. They expire on their own, so no rotation or explicit revocation is needed. Requests to the STS API are recorded by [AWS CloudTrail](https://aws.amazon.com/cloudtrail/), including caller identity and timestamp.

| Indicator                                 | Source                                                                                                                         | Meaning                                                                    |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- |
| Repeated failed `AssumeRole` calls        | CloudTrail, with [CloudWatch](https://aws.amazon.com/cloudwatch/) or [EventBridge](https://aws.amazon.com/eventbridge/) alarms | Possible attempt to reach a role without authorization                     |
| STS API requests by unexpected principals | CloudTrail                                                                                                                     | Useful for post-incident investigation of who requested a session and when |

## STS and access management

Federation and cross-account access both rely on STS, avoiding the need to create permanent IAM users for external identities.

| API Call                    | Credentials Issued For                                                                                       |
| --------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `AssumeRoleWithWebIdentity` | Users authenticated by a public identity provider                                                            |
| `AssumeRoleWithSAML`        | Users authenticated by an organization's internal identity system (Security Assertion Markup Language, SAML) |
| `GetFederationToken`        | Users authenticated by a custom identity broker                                                              |

* **Cross-account access:** `AssumeRole` is the core mechanism. Add principals from another account to the role's trust policy, and those users can access resources without a permanent identity in the owning account.
* **EC2 workloads:** Applications on Elastic Compute Cloud (EC2) instances assume roles through STS and receive temporary access to AWS services without stored keys.

## Assuming roles with STS

In the console, STS is called automatically when a role is assumed. In the command line, the call must be made explicitly. The caller must be authenticated as an IAM user permitted to assume the target role.

1. Request a session for the role:

```bash
user01@workstation01:~$ aws sts assume-role --role-arn "arn:aws:iam::123456789012:role/AcmeCorp-AuditRole" --role-session-name analyst1-session
{
    "Credentials": {
        "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "SessionToken": "IQoJb3JpZ2luX2VjEXAMPLETOKENVALUE...",
        "Expiration": "2026-10-05T20:15:42+00:00"
    },
    "AssumedRoleUser": {
        "AssumedRoleId": "AROAIOSFODNN7EXAMPLE:analyst1-session",
        "Arn": "arn:aws:sts::123456789012:assumed-role/AcmeCorp-AuditRole/analyst1-session"
    }
}
```

2. Export the three returned values as environment variables:

```bash
user01@workstation01:~$ export AWS_ACCESS_KEY_ID=ASIAIOSFODNN7EXAMPLE
user01@workstation01:~$ export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
user01@workstation01:~$ export AWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjEXAMPLETOKENVALUE...
```

3. Confirm the active identity:

```bash
user01@workstation01:~$ aws sts get-caller-identity
{
    "UserId": "AROAIOSFODNN7EXAMPLE:analyst1-session",
    "Account": "123456789012",
    "Arn": "arn:aws:sts::123456789012:assumed-role/AcmeCorp-AuditRole/analyst1-session"
}
```

The AWS CLI checks environment variables before other sources such as the credentials file, so once these are set, subsequent CLI calls run under the role session.

| Symptom                                        | Likely Cause                                            | Verification Method                            | Resolution                            |
| ---------------------------------------------- | ------------------------------------------------------- | ---------------------------------------------- | ------------------------------------- |
| `get-caller-identity` still shows the IAM user | Environment variables not exported in the current shell | `env \| grep AWS_`                             | Re-export all three variables         |
| Calls fail after some time                     | Session expired (typically one hour)                    | Check `Expiration` in the `assume-role` output | Run `assume-role` again and re-export |

## In this lab

The workflow is: create an access key for an existing IAM user, configure the CLI with it, assume a role through STS, then use the role session to read from S3.

```bash
user01@workstation01:~$ aws configure
AWS Access Key ID [None]: AKIAIOSFODNN7EXAMPLE
AWS Secret Access Key [None]: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
Default region name [None]: eu-west-1
Default output format [None]: json
```

Retrieve an object from Amazon Simple Storage Service (S3) once the role credentials are active:

```bash
user01@workstation01:~$ aws s3api get-object --bucket acmecorp-reports --key audit/summary.txt summary.txt
```

***
