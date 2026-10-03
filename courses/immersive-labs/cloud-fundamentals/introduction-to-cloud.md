# Introduction to Cloud

## Cloud defined

Cloud computing, per the [National Institute of Standards and Technology (NIST)](https://www.nist.gov) definition, is on-demand network access to a shared pool of configurable computing resources (servers, storage, networks, applications) that can be provisioned and released with minimal management overhead. In practice, compute, storage, and application resources are hosted and managed by a third-party provider and accessed over the internet rather than running on local hardware, with data replicated across multiple data centers for availability.

The access model is the key distinction from local computing: a [Google Docs](https://docs.google.com) file is edited through a browser against data stored remotely and is immediately accessible from any device, while a [Microsoft Word](https://www.microsoft.com/microsoft-365/word) file is stored and edited locally, requiring manual transfer to access it elsewhere.

Cloud computing is enabled by virtualization: a physical host machine is partitioned into virtual machines, each allocated a share of the host's hardware resources. Because virtual machines use hardware more efficiently than dedicated physical servers, one host can run many workloads simultaneously, which lowers infrastructure cost and enables rapid on-demand provisioning.

## Models of cloud computing

Software as a Service (SaaS), Platform as a Service (PaaS), and Infrastructure as a Service (IaaS) are the three primary cloud service models, differentiated by how much of the technology stack the provider manages versus the customer.

| Model                              | Provider Manages                                  | Customer Manages                     | Example Providers                                                                                          |
| ---------------------------------- | ------------------------------------------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| Software as a Service (SaaS)       | Full stack: infrastructure, platform, application | Data and usage only                  | [Dropbox](https://www.dropbox.com), [Netflix](https://www.netflix.com), [Shopify](https://www.shopify.com) |
| Platform as a Service (PaaS)       | Infrastructure and runtime platform               | Application code and data            | [Heroku](https://www.heroku.com), [AWS](https://aws.amazon.com)                                            |
| Infrastructure as a Service (IaaS) | Virtualized compute, storage, network             | Operating system, applications, data | [Microsoft Azure](https://azure.microsoft.com), [Google Cloud Platform](https://cloud.google.com)          |

## The advantages of using cloud

Commonly cited operational benefits include reduced infrastructure management overhead, low upfront capital cost, elastic scaling of compute resources, and disposable/redeployable virtual machines that support fast recovery after compromise and automated backup-based disaster recovery.

## What to consider when adopting cloud

| Consideration                          | Description                                                               | Security/Operational Implication                                                                              |
| -------------------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Internet dependency                    | Access requires sufficient network connectivity and bandwidth             | Loss of connectivity removes access to all cloud-hosted services                                              |
| Provider reliance                      | Provider outages are outside customer control                             | Requires a redundancy plan for business-critical functions                                                    |
| Shared infrastructure and data transit | Workloads run on shared host infrastructure; data moves over the internet | Increases exposure compared to isolated on-premise hosting; sensitive data may warrant avoiding cloud transit |
| Recurring cost                         | Ongoing subscription/usage fees replace one-time capital spend            | May exceed on-premise cost over the long term depending on usage                                              |
| Limited control (SaaS/PaaS)            | Provider manages the backend                                              | Restricts configuration options; may force specific product versions or vendors                               |
| Contractual inflexibility              | Providers often use non-negotiable contract terms                         | Reduces negotiating leverage for the customer                                                                 |
| Reduced network visibility             | Most of the stack runs in provider-managed, remote infrastructure         | Degrades the customer's ability to identify and troubleshoot technical and security issues                    |

***
