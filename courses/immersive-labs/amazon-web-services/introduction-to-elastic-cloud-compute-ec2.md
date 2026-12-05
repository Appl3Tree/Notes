# AWS: Introduction to Elastic Cloud Compute (EC2)

## What is EC2?

Amazon [Elastic Compute Cloud](https://aws.amazon.com/ec2/) (EC2) provides on-demand, scalable compute instances (virtual machines) in AWS, used to scale compute capacity quickly, host highly available application servers, run high-performance computing workloads, and support disaster recovery at a lower cost than traditional on-premises compute. Instances are created and configured through the AWS Management Console, then built out freely without needing physical hardware.

## EC2 instance types

EC2 offers more than 350 instance types, grouped into five categories:

* General purpose
* Compute optimized
* Memory optimized
* Accelerated computing
* Storage optimized

Within a category, instance types trade off cost, performance, and specialization. In the general-purpose category, the M5a variant lowers cost relative to the base M5 in exchange for a slower processor, while the M5n variant adds enhanced networking while remaining general purpose. For smaller, cheaper workloads, the T4g burstable instance family targets microservices and virtual desktops, allowing brief bursts above baseline CPU performance.

## What are the plan options?

Pricing model selection affects both cost and service continuity:

| Pricing Model      | Description                                                                              | Best For                                                                      |
| ------------------ | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| On-demand          | Pay by the hour or second with no commitment.                                            | Testing, short-term use, traffic spikes.                                      |
| Savings plans      | Lower per-usage rate in exchange for committing to consistent usage over a year or more. | Large, consistent traffic volumes.                                            |
| Spot instances     | Bid on spare EC2 capacity at a large price reduction.                                    | Non-critical workloads, or workloads only viable at low cost.                 |
| Reserved instances | Reserve capacity for a fixed term at a reduced rate versus on-demand.                    | Large, consistent traffic on critical applications, with headroom for spikes. |
| Dedicated hosts    | Reserve capacity on a physical server for exclusive use.                                 | Reusing existing server-bound licenses or meeting compliance requirements.    |

## Features of EC2

| Feature                      | Detail                                                                                                                                                                                                     |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Availability                 | Service level agreement (SLA) commits to over 99.99% uptime.                                                                                                                                               |
| High-performance computing   | Specialized instances with high-throughput networking and compute power support big data analytics and machine learning without upfront hardware investment.                                               |
| Security                     | Instances meet security standards trusted by financial institutions such as banks and insurers; custom security groups can further restrict access.                                                        |
| Backup and disaster recovery | Running backup instances on EC2 is typically cheaper than maintaining physical backup infrastructure, and replacement instances can be provisioned quickly to reduce downtime.                             |
| Development and testing      | Scalable instances support large test and development environments without upfront hardware cost, and integrate with AWS development tooling such as [CodePipeline](https://aws.amazon.com/codepipeline/). |

## The drawbacks

| Drawback              | Detail                                                                                                                                                                                                               |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Internet dependency   | Instances are unreachable without an active internet connection.                                                                                                                                                     |
| Rigid instance types  | Increasing CPU or RAM requires migrating to a larger instance type; an existing instance cannot be expanded in place.                                                                                                |
| AWS service limits    | Default soft limit of 20 EC2 instances per region, raised only via a manual AWS support request; hard limit of 100 security groups per virtual private cloud (VPC), restricting per-instance security configuration. |
| Retraining staff      | Migrating to EC2 requires staff to learn processes that differ from traditional on-premises administration.                                                                                                          |
| Technical support fee | Vendor technical support typically costs more than equivalent in-house support for on-premises infrastructure.                                                                                                       |

***
