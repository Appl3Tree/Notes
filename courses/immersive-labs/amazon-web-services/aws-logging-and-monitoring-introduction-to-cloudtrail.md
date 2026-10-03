# AWS Logging and Monitoring: Introduction to CloudTrail

## What is CloudTrail?

[AWS CloudTrail](https://aws.amazon.com/cloudtrail/) is an Amazon Web Services (AWS) service that records actions in an AWS environment and is enabled automatically on every account. It captures activity from the AWS Management Console, Application Programming Interface (API) calls, command-line tools, and actions taken by other AWS services on the account's behalf. Each record is a CloudTrail event; "event" and "log" are used interchangeably.

Purpose: simplify security analysis, improve troubleshooting, and support auditing requirements.

| Destination                        | Use                                                       |
| ---------------------------------- | --------------------------------------------------------- |
| CloudTrail console                 | Manual review of events                                   |
| Simple Storage Service (S3) bucket | Long-term storage, compliance retention                   |
| CloudWatch Logs                    | Feeds CloudWatch Alarms and Events for automated response |

Analysis options: review in the CloudTrail console, query with Amazon Athena, or export to third-party log aggregators.

```
AWS activity (console, API, CLI, services acting on your behalf)
        │
        ▼
   CloudTrail events
        │
        ├──► CloudTrail console ──► manual review / Athena / third-party aggregators
        ├──► S3 bucket
        └──► CloudWatch Logs ──► CloudWatch Alarms and Events ──► automated action
```

## Features of CloudTrail

| Feature                           | What It Does                                                                                                                             | Security Value                                                |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| Log file encryption               | Encrypts logs with a customer-managed AWS Key Management Service (KMS) key                                                               | Only intended parties can read sensitive log content          |
| Log file integrity validation     | Detects modification or deletion of log files stored in S3                                                                               | Improves non-repudiation                                      |
| Insights                          | Alerts on unusual activity such as API call spikes or services hitting rate limits                                                       | Enables corrective action on resource provisioning            |
| Data events and management events | Record actions taken through the API or console, including AWS account, Identity and Access Management (IAM) role, and source IP address | Supports compliance, security monitoring, and troubleshooting |
| Integrations                      | Connects with services such as Lambda and CloudWatch to process logs and respond to alerts                                               | Automates response and reduces incident response time         |

## Benefits of CloudTrail

| Benefit               | How It Helps                                                                                                                                       | Example                                                                                       |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Compliance            | Event logs stored in S3 satisfy activity record-keeping requirements; CloudWatch Logs integration detects compliance-breaking events automatically | Retained audit trail in S3                                                                    |
| Visibility            | Logs show accounts, source IP addresses, and timestamps for API and console activity; can feed log management and analytics tools                  | Detect anomalous user behavior                                                                |
| Troubleshooting       | Shows configuration changes to resources within a time window                                                                                      | Security group modified via API call                                                          |
| Automated security    | CloudWatch triggers predefined processes when CloudTrail records specific events                                                                   | API call makes an S3 bucket public; CloudWatch detects it and triggers a process to revert it |
| Resource provisioning | Insights detect unusual behavior early; Lambda functions can scale or reprovision resources in response                                            | Automated scaling after a detected spike                                                      |

{% hint style="warning" %}
Do not rely on CloudTrail alone for logging, log analysis, or automated security response. Pair it with specialized external security tools to keep redundancy in each area CloudTrail covers.
{% endhint %}

## CloudTrail Event History

Event History is the default CloudTrail functionality present on every AWS account. It covers certain management activity for the past 90 days and is viewed in the CloudTrail **Event History** tab of the console.

| Limitation                                | Impact                                 |
| ----------------------------------------- | -------------------------------------- |
| Only some AWS services are included       | Incomplete activity coverage           |
| No retrieval of events older than 90 days | No long-term forensic or audit history |
| Encryption cannot be customized           | No customer-managed KMS key            |

{% hint style="info" %}
AWS recommends against relying on Event History and instead advises configuring Trails that retain records indefinitely. The lab series intentionally withholds Event History access to mirror this best practice.
{% endhint %}

#### Field Notes

| Item                     | Value                                                             |
| ------------------------ | ----------------------------------------------------------------- |
| Default coverage         | Management activity, last 90 days, Event History tab              |
| Persistent logging       | Configure a Trail delivering to S3 and optionally CloudWatch Logs |
| Encryption               | Customer-managed KMS key (Trails only, not Event History)         |
| Tamper detection         | Log file integrity validation on S3-stored logs                   |
| Anomaly detection        | CloudTrail Insights                                               |
| Event fields of interest | AWS account, IAM role, source IP address, timestamp               |
| Analysis tools           | CloudTrail console, Amazon Athena, third-party aggregators        |

***
