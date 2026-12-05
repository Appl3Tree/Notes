# AWS: Introduction to Simple Storage Service (S3)

## What is S3?

Amazon Simple Storage Service ([S3](https://aws.amazon.com/s3/)) is Amazon Web Services' (AWS) object storage service: scalable, secure, low-cost, and highly available, suitable for data lakes, backups, archiving, website hosting, Internet of Things (IoT) data ingestion, and big data analytics.

Objects (files and their metadata) are stored in buckets, the S3 equivalent of a folder, hosted in the cloud and reachable over the internet or from other AWS services. A bucket is created in a chosen region (typically the one closest to reduce latency), given a globally unique name, and assigned one or more storage classes for the data it holds. Buckets are managed through the AWS Management Console, the command line, or the S3 API, which also handles security configuration alongside upload and retrieval.

## S3 storage classes

Storage class selection depends on access frequency, retrieval speed, pricing, and (in some cases) durability and redundancy requirements. A single S3 bucket can host objects across multiple storage classes simultaneously.

## S3 security

New S3 buckets do not enable server access logging or object-level API logging by default, and AWS users can only access S3 resources (buckets and objects) they created themselves. Additional security capabilities include:

| Feature                                                                                  | Detail                                                                                                                                                                      |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Block Public Access                                                                      | Console-level control to detect and remove public access across all buckets, restricting access to defined points such as a virtual private cloud (VPC).                    |
| Object Lock                                                                              | Prevents deletion of object versions for a defined retention period, supporting compliance record-keeping.                                                                  |
| [AWS Trusted Advisor](https://aws.amazon.com/premiumsupport/technology/trusted-advisor/) | Scans AWS environments for security gaps, including open access permissions and missing logging configuration.                                                              |
| [Amazon Macie](https://aws.amazon.com/macie/)                                            | Uses machine learning to discover and protect sensitive data.                                                                                                               |
| Encryption                                                                               | Server-side encryption for data at rest and client-side encryption for uploads.                                                                                             |
| Identity and Access Management (IAM)                                                     | Manages users and resource access; bucket policies set permissions across all objects in a bucket, while access control lists (ACL) authorize access to individual objects. |

## Features of S3

Beyond standard AWS benefits (low cost, scalability, easy migration), S3 provides:

| Feature        | Detail                                                                                                                                                                         |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Availability   | Service level agreement (SLA) commits to over 99.99% uptime.                                                                                                                   |
| Durability     | Designed for 99.999999999% durability ("eleven nines"), making data loss extremely unlikely.                                                                                   |
| Versioning     | Preserves every prior version of an object through operations such as delete, preventing accidental data loss.                                                                 |
| Data backup    | Supports backup of physical databases to the cloud, with long-term archival via Glacier storage classes.                                                                       |
| Cost savings   | S3 Intelligent-Tiering shifts objects between storage classes based on access patterns, reducing cost for infrequently accessed data.                                          |
| Compliance     | Maintains compliance programs such as PCI-DSS and the Health Insurance Portability and Accountability Act (HIPAA); integrates with Amazon Macie for sensitive data protection. |
| Query-in-place | Amazon Redshift Spectrum runs analytics directly on data at rest in S3; S3 Select retrieves data subsets to improve query performance.                                         |

***
