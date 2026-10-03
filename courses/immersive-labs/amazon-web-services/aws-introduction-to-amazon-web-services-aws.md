# AWS: Introduction to Amazon Web Services (AWS)

## What is AWS?

[Amazon Web Services](https://aws.amazon.com) (AWS) is a cloud computing platform offering more than 175 managed services, spanning compute, storage, database, and emerging fields such as machine learning and quantum computing. It is considered a market leader alongside [Google Cloud Platform](https://cloud.google.com) and [Microsoft Azure](https://azure.microsoft.com). AWS operates on a pay-as-you-go (PAYG) pricing model with volume-based discounts: customers pay only for what they consume, and the per-unit cost decreases as usage scales up.

## AWS services

AWS groups its catalog into Infrastructure as a Service (IaaS), Platform as a Service (PaaS), and Software as a Service (SaaS) offerings, spanning compute, storage, serverless functions, content delivery networks (CDN), and management tooling. An environment can be built natively on AWS or migrated onto it from existing infrastructure.

## How, where, and when can I use AWS?

AWS services are provisioned and configured through a web browser and become available almost immediately, with official and community guides covering most services. [AWS Database Migration Service](https://aws.amazon.com/dms/) (DMS) and [AWS Server Migration Service](https://aws.amazon.com/server-migration-service/) (SMS) convert existing on-premises servers and databases to run on AWS.

AWS runs data centers, referred to as availability zones, across multiple geographic regions, letting a workload be restricted to a single region or replicated across regions for global reach. [Amazon CloudFront](https://aws.amazon.com/cloudfront/) provides load balancing and edge caching to speed up global content delivery and improve reliability. AWS states a target platform uptime of 99.999% ("five nines"), with service level agreements (SLA) guaranteeing 99.99% uptime for high-traffic services such as [Elastic Compute Cloud](https://aws.amazon.com/ec2/) (EC2) and [Simple Storage Service](https://aws.amazon.com/s3/) (S3).

| Metric                          | Value                  |
| ------------------------------- | ---------------------- |
| Availability zones              | 77                     |
| Geographic regions              | 24                     |
| Target platform uptime          | 99.999% ("five nines") |
| SLA-guaranteed uptime (EC2, S3) | 99.99%                 |

## What are the benefits of using AWS?

| Benefit           | Detail                                                                                                                                                                            |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cost savings      | No upfront infrastructure cost; billing is usage-based.                                                                                                                           |
| Adaptability      | Low-cost migration tooling simplifies moving existing infrastructure onto AWS.                                                                                                    |
| Scalability       | Virtualized infrastructure scales on demand, useful for absorbing traffic surges.                                                                                                 |
| Security          | AWS data centers are operated by dedicated security teams, often exceeding what an individual business could maintain in-house.                                                   |
| Reliability       | Global data centers with CDN-based load balancing keep services available on average over 99.9% of the time (e.g., EC2).                                                          |
| Disaster recovery | Automated backup and archival services such as [Amazon S3 Glacier](https://aws.amazon.com/s3/storage-classes/glacier/) let corrupted infrastructure be rebuilt without data loss. |

## Why might I avoid adopting AWS?

| Drawback            | Detail                                                                                                                                                                                                                   |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Internet dependency | Cloud services are unreachable without an active internet connection.                                                                                                                                                    |
| Support costs       | Vendor technical support can cost more than equivalent in-house support.                                                                                                                                                 |
| Service quotas      | AWS enforces default limits, e.g. 500 security groups per [Amazon Virtual Private Cloud](https://aws.amazon.com/vpc/) (VPC) and 100 VPCs per region, which require a support request to raise and can constrain scaling. |
| Recurring costs     | At high usage volumes, PAYG billing can exceed the long-term cost of owned infrastructure.                                                                                                                               |

***
