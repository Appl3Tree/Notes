# Microsoft Azure Basics: Storage Accounts

## Summary

Azure storage accounts hold blobs, files, queues, and tables in the cloud, and a misconfigured account exposes the data inside it.

### Creating storage accounts

The Storage accounts service page in the [Microsoft Azure](https://azure.microsoft.com) portal lists every account the signed-in identity can view. Each account sits inside a resource group, which sits inside a subscription.

Account names can form part of a domain name:

| Constraint | Requirement                        |
| ---------- | ---------------------------------- |
| Uniqueness | Globally unique across Azure       |
| Characters | Lowercase letters and numbers only |
| Length     | 3 to 24 characters                 |

Example: `acmecorpstore01`

Basic configuration options:

| Option                          | Notes                                                 |
| ------------------------------- | ----------------------------------------------------- |
| Subscription and resource group | Parent scopes for the account                         |
| Name                            | Must meet the constraints above                       |
| Region                          | Deployment location                                   |
| Performance                     | Standard (general-purpose) or Premium (lower latency) |
| Redundancy                      | See table below                                       |

| Redundancy                        | Replication Scope                      |
| --------------------------------- | -------------------------------------- |
| Locally-redundant storage (LRS)   | Single datacenter                      |
| Zone-redundant storage (ZRS)      | Multiple datacenters within one region |
| Geo-redundant storage (GRS)       | Multiple regions                       |
| Geo-zone-redundant storage (GZRS) | Multiple zones across multiple regions |

Data is always replicated for durability. The redundancy setting only controls where the copies live. After the basic options, the account can be created immediately, or configured further under networking, data protection, encryption, and tags.

Network access defaults to public access from all networks. To restrict it, [configure Azure Storage firewalls](https://learn.microsoft.com/en-gb/azure/storage/common/storage-network-security?tabs=azure-portal) to allow only specific networks or IP addresses.

The creator inherits permissions over the new account, usually Contributor or Owner, depending on role assignments at the parent resource group or subscription.

## Types of storage

One storage account can host all four types, so they share the same permissions and configuration.

| Type        | Description                                                    | Typical Use Cases                                                      |
| ----------- | -------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Containers  | Blob storage, general-purpose object store                     | Static assets served to browsers, log files, video and audio libraries |
| File shares | File-sharing service mountable on on-premises or cloud servers | Migrating applications that depend on local file shares                |
| Queues      | Holds large numbers of messages that external clients poll     | Tracking work items for asynchronous processing                        |
| Tables      | NoSQL store with more structure than blobs                     | Backend database for lightweight web applications                      |

### Access control for storage accounts

Roles are assigned to principals (users or groups) and can be scoped to the whole storage account or to a single resource such as a blob container or file share.

1. Open the account or the specific storage resource.
2. Select **Access Control (IAM)** in the resource menu to view existing permissions.
3. Select **Add role assignment**.
4. Choose a role, select the principal, and set the scope.

| Role Type      | Examples                  | Behavior                                                                                                |
| -------------- | ------------------------- | ------------------------------------------------------------------------------------------------------- |
| Standard roles | Owner, Reader             | Apply to the account or to resources within it                                                          |
| Data roles     | Storage Queue Data Reader | Grants access to data (queues and their messages) without exposing how the queue resource is configured |

Data roles separate data access from configuration visibility, which supports least privilege.

### Uploading data to storage accounts

The **Storage browser** blade in the resource menu is used to view and modify stored data. It shows counts for containers and blobs, file shares and files, tables, and queues and messages, and can create new containers, file shares, tables, or queues. Each type is also reachable under **Data storage** in the resource menu.

Container settings on the **Containers** blade:

| Setting                        | Detail                                                                  |
| ------------------------------ | ----------------------------------------------------------------------- |
| Name                           | Does not need to be globally unique; lowercase letters and numbers only |
| Public access level: Private   | No anonymous access at any level                                        |
| Public access level: Blob      | Anonymous access to blobs within the container                          |
| Public access level: Container | Anonymous access to the whole container                                 |

1. Open **Containers** and create a container with a name and access level.
2. Select the container and choose **Upload** to add files.
3. Optionally create directories inside the container and upload into them.

***
