# Microsoft Azure Basics: Fundamental Concepts

## Summary

Microsoft Azure is a public cloud platform (alongside Amazon Web Services and Google Cloud Platform) that provides managed services ranging from core infrastructure to machine learning-based security tooling, with native integration into on-premises Active Directory and Office 365.

## Prerequisites

General cloud computing knowledge helps but is not required (prior lab: [Introduction to Cloud](https://immersivelabs.online/labs/introduction-to-cloud)).

## Global infrastructure and regions

Azure regions, paired regions, availability zones (AZs), and the [Azure global backbone network](https://learn.microsoft.com/en-us/azure/networking/microsoft-global-network) determine where resources run, how they fail over, and how they meet data residency requirements.

| Construct         | Definition                                                                                        | Connectivity                                                                                                                            | Resilience Behavior                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Region            | Geographic grouping of datacenters (60+ exist). Resources are pinned to a region, e.g. `UK South` | Regions are linked by the Azure global backbone, a private network with high throughput and low latency that avoids the public internet | Spreading resources across regions protects against datacenter failure and disasters                     |
| Paired region     | Each region is paired with a geographically close one, e.g. `UK South` and `UK West`              | Same backbone                                                                                                                           | Some services (e.g. storage accounts) automatically back up to the paired region                         |
| Availability zone | Multiple physical locations inside one region, each with independent power and networking         | Sub-millisecond latency between zones in a region                                                                                       | Protects against damage or attack on a single datacenter; some services back up across AZs automatically |

## Tenants, subscriptions, and resource groups

Azure organizes resources in a hierarchy of management groups, subscriptions, and resource groups, all bound to a single Microsoft Entra ID tenant. Security and policy are usually applied at the top and inherited downward.

| Level            | Definition                                                                    | Notes                                                                                                                                                                                                                 |
| ---------------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resource         | Single instance of a service (a virtual machine, a database table)            | Usually tied to a region or AZ; global services such as Domain Name System (DNS) are exceptions                                                                                                                       |
| Resource group   | Collection of resources; each resource belongs to exactly one                 | Metadata only, not tied to a region, so it can hold resources from multiple regions. Commonly grouped by application or shared lifecycle (VM, network interface, and disk together). Billing can be tracked per group |
| Subscription     | Collection of resource groups; each group belongs to exactly one subscription | Linked to one Entra ID tenant. Used for organizational boundaries such as production vs staging, product, or region                                                                                                   |
| Management group | Optional container for subscriptions or child management groups               | Root management group sits at the top; child groups nest under a parent or the root. Example: a `UK` group containing `UK-production` and `UK-staging` subscriptions                                                  |

```
Microsoft Entra ID tenant (outside the management group hierarchy)
        |
        | (root management group must be associated with one tenant)
        v
Root management group
  |-- Child management group (e.g. UK)
  |     |-- Subscription (e.g. UK-production)
  |     |     |-- Resource group
  |     |     |     |-- Resource (VM, NIC, disk)
  |     |-- Subscription (e.g. UK-staging)
  |-- Subscription (attached directly to root)
        |-- Resource group
              |-- Resource
```

### Resource identifiers

Every resource has a unique identifier and a friendly name. The identifier is either a globally unique ID (GUID) or a path composed of the subscription, resource group, provider, and friendly name.

| Identifier Type  | Composition                                                                                  | Example                                              |
| ---------------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| GUID             | Globally unique value                                                                        | Subscription: `3f8a12c4-77b1-4d0e-9a52-c6e1b0d2a8f7` |
| Resource ID path | Subscription + resource group + provider + friendly name (friendly name alone is not unique) | See below                                            |

```
/subscriptions/3f8a12c4-77b1-4d0e-9a52-c6e1b0d2a8f7/resourceGroups/acmecorp-rg/providers/Microsoft.Compute/virtualMachines/vm01
```

## Key Azure services

Core Azure services span compute, storage, networking, and serverless categories.

| Service          | Purpose                                                                                                                                       |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Storage accounts | Basic data storage for blobs, objects, file shares, and more                                                                                  |
| Virtual networks | Private networks in which resources communicate; optional internet access and connectivity to other networks                                  |
| Virtual machines | Provision compute capacity, e.g. virtual servers                                                                                              |
| Containers       | Run containerized applications on managed infrastructure ([Azure Containers](https://azure.microsoft.com/en-gb/products/category/containers)) |
| Functions        | Function as a service (FaaS): choose a managed runtime and run serverless code at scale                                                       |

## Microsoft Azure and Microsoft Entra ID identities

[Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/fundamentals/whatis) is Microsoft's cloud identity provider for **cloud** identities. One instance is a tenant, and an organization (e.g. AcmeCorp) usually maps to one tenant. The tenant manages users and identities, and every root management group and its contents must associate with a single tenant. A tenant user such as `user01@AcmeCorp.local` can hold access to Azure resources and other Microsoft services (Microsoft 365, OneDrive).

Azure assigns permissions to cloud resources with Role Based Access Control (RBAC).

| Role                                                                                              | Permissions                                                         |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| [Owner](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles#owner)   | Full control over the resource (create, read, update, delete, etc.) |
| [Reader](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles#reader) | Read operations only                                                |

## Accessing Azure

The web portal at `https://portal.azure.com` (logged in with an Entra ID identity) is the beginner-friendly graphical interface, but manual navigation is error-prone and slow for repetitive tasks. Programmatic options cover those cases.

| Method                                                                  | Description                                                                                                                                                              | Command Format                          | Best For                                                                       |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- | ------------------------------------------------------------------------------ |
| Portal                                                                  | Browser GUI                                                                                                                                                              | N/A                                     | Beginners, one-off changes                                                     |
| [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/)               | Command line interface (CLI) for terminals                                                                                                                               | `az <service> <action> --<argument>`    | Scripting recurring actions, rapid iteration                                   |
| [Azure PowerShell](https://learn.microsoft.com/en-us/powershell/azure/) | PowerShell module of cmdlets, built on .NET, calling Azure APIs through Representational State Transfer (REST) calls                                                     | `<Cmdlet-Name> -<Parameter> <argument>` | PowerShell-based automation                                                    |
| APIs and [SDKs](https://azure.microsoft.com/en-us/downloads/)           | Public APIs queryable with raw Hypertext Transfer Protocol (HTTP) requests; SDKs (Python, Java, JavaScript, .NET, Go, C) wrap requests and can auto-discover credentials | Language-specific                       | Embedding Azure operations in application code (SDK recommended over raw HTTP) |

```bash
user01@workstation01:~$ az group create -n acmecorp-rg -l uksouth
```

```powershell
PS C:\Users\user01> New-AzADServicePrincipal -DisplayName AcmeApp-SP
```

***
