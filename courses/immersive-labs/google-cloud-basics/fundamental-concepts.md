# Google Cloud Basics: Fundamental Concepts

## Summary

[Google Cloud](https://cloud.google.com/docs/overview) is Google's public cloud platform for compute, storage, networking, managed applications, security, and related cloud services. Its architecture centers on globally distributed infrastructure, identity integration, and a hierarchical resource model.

## Prerequisites

| Capability                   | Required Condition    | Why It Matters                                                                                         |
| ---------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------ |
| Cloud computing fundamentals | Helpful, not required | Makes concepts such as regions, virtual machines, networking, and managed services easier to recognize |

## Google Cloud vs. Google Cloud Platform

Google renamed **Google Cloud Platform (GCP)** to **Google Cloud** in 2022. Older documentation, tools, and discussions may still use **GCP**.

The term **Google Cloud** can also refer more broadly to Google's cloud-oriented product portfolio, including Google Workspace. In these notes, **Google Cloud** refers to the public cloud service platform.

## Identities in Google: Cloud, Workspace, Cloud Identity, and Admin

Google Cloud separates cloud resource authorization from the directory systems that provide human identities.

| Component                                                  | Purpose                                                       | Security Role                                                                                                     |
| ---------------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| [Google Workspace](https://workspace.google.com/)          | Productivity suite and organizational user directory          | Provides managed user accounts and authentication controls such as multi-factor authentication (MFA)              |
| [Google Cloud Identity](https://cloud.google.com/identity) | Identity and access management platform for Google identities | Supplies identities that can authenticate to Google Cloud without requiring the full Workspace productivity suite |
| [Google Admin console](https://admin.google.com/)          | Administrative interface for directory services               | Manages users, groups, devices, applications, authentication, and directory configuration                         |
| Google Cloud console                                       | Cloud resource administration                                 | Applies authorization through roles and policies to Google Cloud resources                                        |

Google Cloud does not independently maintain its own human-user directory. Human identities originate from **Google Workspace** or **Google Cloud Identity** and are then authorized to access cloud resources.

A **tenant** is the directory boundary containing users, groups, configuration, and related identity data. In this ecosystem, the tenant is represented by either:

* a Google Workspace account
* a Google Cloud Identity account

Google Workspace and Cloud Identity share underlying identity technology and APIs and are broadly equivalent from the perspective of authenticating organizational users into Google Cloud.

Each Google Cloud Identity account is associated with a Google Cloud **Organization** in a one-to-one relationship.

```
Google Workspace / Cloud Identity
            |
            | authenticates user
            v
      Google sign-in
            |
            v
       Google Cloud
            |
            | IAM roles and policies
            v
      Cloud resources
```

Authentication and cloud authorization are therefore distinct:

| Function                      | Primary Location                  |
| ----------------------------- | --------------------------------- |
| User and group administration | Google Admin console              |
| Authentication controls       | Google Workspace / Cloud Identity |
| Resource authorization        | Google Cloud IAM                  |
| Role assignment               | Google Cloud resource hierarchy   |

## Global infrastructure and regions

Google Cloud distributes infrastructure across **regions**, **zones**, and physical data centers. Placement affects latency, availability, resiliency, and data residency.

| Layer                   | Description                                     | Operational Significance                                                              |
| ----------------------- | ----------------------------------------------- | ------------------------------------------------------------------------------------- |
| Region                  | Geographic deployment area                      | Used for workload locality, regulatory requirements, latency, and regional resilience |
| Zone                    | Independent deployment location within a region | Allows workloads to survive failures affecting another zone                           |
| Data center             | Physical infrastructure inside a zone           | Uses independent physical systems such as power and networking                        |
| Point of Presence (POP) | Edge location connected to Google's network     | Brings traffic closer to users before traversing external networks                    |

A resource can be deployed into a named region such as:

```
europe-west1
```

A region contains multiple zones, and a zone can contain multiple physical data centers.

```
Google global network
        |
        +-- Region
        |     |
        |     +-- Zone
        |     |    |
        |     |    +-- Data center
        |     |    +-- Data center
        |     |
        |     +-- Zone
        |          |
        |          +-- Data center
        |
        +-- Region
              |
              +-- Zone
```

Google interconnects regions through its private software-defined global network. This provides high-speed, low-latency connectivity between Google locations.

Points of presence extend this network toward users and external networks. Keeping traffic on Google's private backbone for more of its path can reduce latency and exposure to the public internet.

Spreading workloads across zones or regions can improve availability because failures affecting one physical location do not necessarily affect the others. Some managed services replicate data across zones automatically.

## Organizations, folders, projects, and resources

[Google Cloud Resource Manager](https://cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy) organizes cloud objects into a hierarchy used for management, billing, policy inheritance, and Identity and Access Management (IAM).

```
Organization
|
+-- Folder
|   |
|   +-- Child Folder
|   |   |
|   |   +-- Project
|   |       |
|   |       +-- Resource
|   |       +-- Resource
|   |
|   +-- Project
|
+-- Project
    |
    +-- Resource
```

| Level        | Purpose                                   | Key Characteristics                                                                               |
| ------------ | ----------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Organization | Top-level administrative boundary         | Associated with one Workspace or Cloud Identity account; enables centralized governance           |
| Folder       | Optional grouping and policy boundary     | Can organize projects by environment, product, business unit, region, or another management model |
| Project      | Mandatory logical container for resources | Supports billing, lifecycle management, APIs, and resource grouping; not tied to a single region  |
| Resource     | Individual service instance               | Examples include a VM or storage bucket; may be zonal, regional, or global                        |

A **resource** is an individual instance of a Google Cloud service, such as:

* a Compute Engine virtual machine
* a Cloud Storage bucket
* a networking component

Most resources have a geographic scope, but some services are global.

Every resource belongs to exactly one **project**. A project is a logical management container rather than a physical deployment location, so one project can hold resources deployed across multiple regions.

Every project belongs beneath an **organization**. Projects may be placed directly under the organization or grouped into one or more nested **folders**.

Folders provide management boundaries such as:

* production vs. staging
* product or application
* business function
* geographic grouping

Policies applied higher in the hierarchy can generally affect descendants.

```
Organization policy / IAM policy
            |
            v
          Folder
            |
            v
        Child Folder
            |
            v
          Project
            |
            v
         Resource
```

This inheritance model makes higher-level permissions particularly security-sensitive because a broadly scoped role may affect many descendant resources.

Google Cloud uses role-based access control through IAM. A role can be assigned at different hierarchy levels:

* organization
* folder
* project
* individual resource

Examples of role intent include:

| Role Type           | Typical Capability                                                            |
| ------------------- | ----------------------------------------------------------------------------- |
| Administrative role | Create, read, update, delete, and otherwise manage the relevant resource type |
| Viewer role         | Read resources without modifying them                                         |

Roles such as **Compute Admin** and **Storage Object Viewer** illustrate this distinction.

## Key Google Cloud services

Core Google Cloud services cover storage, networking, virtual machines, containers, and serverless execution. :chatgpt-content-reference{index="0"}

| Service                                                                     | Category                           | Purpose                                                                           |
| --------------------------------------------------------------------------- | ---------------------------------- | --------------------------------------------------------------------------------- |
| [Cloud Storage](https://cloud.google.com/storage)                           | Object storage                     | Stores scalable unstructured data such as documents, images, audio, and video     |
| [VPC Networks](https://cloud.google.com/vpc)                                | Networking                         | Creates virtual private networks through which Google Cloud resources communicate |
| [Compute Engine](https://cloud.google.com/compute)                          | Infrastructure as a Service (IaaS) | Provisions and operates virtual machines                                          |
| [Cloud Run](https://cloud.google.com/run/docs/overview/what-is-cloud-run)   | Managed compute                    | Runs containerized applications without directly managing underlying servers      |
| [Cloud Run functions](https://cloud.google.com/run/docs/functions/overview) | Function as a Service (FaaS)       | Executes serverless functions that can scale according to workload                |

#### VPC Networks

A Virtual Private Cloud (VPC) network provides logical network connectivity between cloud resources. :chatgpt-content-reference{index="1"}

It can also provide:

* internet connectivity
* connectivity to other networks
* network segmentation and communication between cloud resources

#### Compute Engine

Compute Engine supplies virtual-machine-based compute capacity. :chatgpt-content-reference{index="2"}

Use it when the workload requires control over a virtual machine rather than a fully managed runtime.

#### Cloud Run

Cloud Run executes containerized applications on a managed platform. :chatgpt-content-reference{index="3"}

#### Cloud Run Functions

Cloud Run Functions provides serverless function execution as part of the Cloud Run platform. :chatgpt-content-reference{index="4"}

## Interacting with Google Cloud

Google Cloud resources can be managed through the web console, command-line tools, APIs, SDKs, and Infrastructure as Code (IaC).

| Method                  | Best For                                | Limitation / Consideration                                                       |
| ----------------------- | --------------------------------------- | -------------------------------------------------------------------------------- |
| Web console             | Interactive administration and learning | Manual actions are slower, harder to reproduce, and more prone to operator error |
| Google Cloud CLI        | Terminal administration and scripting   | Requires knowledge of command structure and authentication                       |
| APIs                    | Direct programmatic control             | Requires handling HTTP requests, authentication, and responses                   |
| SDKs / client libraries | Application integration                 | Adds language-specific dependencies                                              |
| Infrastructure as Code  | Repeatable infrastructure deployment    | Requires maintaining declarative configuration and state                         |

#### Google Cloud CLI

The Google Cloud command-line interface supports scripting, automation, and repeatable resource administration. :chatgpt-content-reference{index="5"}

General command structure:

```bash
$ gcloud <group> <action> <argument> --<flag>
```

Example project creation:

```bash
$ gcloud projects create acme-app-prod --folder=production
```

The command identifies:

| Element  | Example               | Meaning                          |
| -------- | --------------------- | -------------------------------- |
| CLI      | `gcloud`              | Google Cloud command-line client |
| Group    | `projects`            | Resource or command family       |
| Action   | `create`              | Operation                        |
| Argument | `acme-app-prod`       | Target project identifier        |
| Flag     | `--folder=production` | Additional command parameter     |

#### Google Cloud APIs and software development kits (SDKs)

Google Cloud exposes public APIs that applications can invoke using HTTP. Client libraries and SDKs provide language-specific wrappers around these APIs. :chatgpt-content-reference{index="6"}

Supported language ecosystems include:

* Python
* Java
* Ruby
* PHP
* Go
* C++

SDKs can simplify:

* authentication
* credential discovery
* request construction
* response handling
* integration with application code

Where a supported SDK exists, it is generally preferable to manually implementing raw HTTP requests unless direct API control is required.

#### Infrastructure as Code (IaC)

Google Cloud integrates with Infrastructure as Code platforms such as [Terraform](https://cloud.google.com/docs/terraform/iac-overview). IaC stores infrastructure definitions in reusable configuration files rather than relying on repeated manual configuration. :chatgpt-content-reference{index="7"}

Key operational benefits:

* reproducible deployments
* version-controlled infrastructure definitions
* standardized configuration
* reduced manual configuration errors
* easier recovery or replication of environments

```
IaC configuration
      |
      v
Version control
      |
      v
Provisioning engine
      |
      v
Google Cloud resources
```

***
