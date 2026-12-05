# Google Cloud Basics: Cloud Storage

## Summary

[Google Cloud Storage](https://cloud.google.com/storage/docs/introduction) is Google Cloud's object storage service for application data, static content, backups, archives, and other unstructured data. Security depends primarily on access-control scope, public-access restrictions, encryption, retention controls, and monitoring.

## An introduction to the Cloud Storage service

Cloud Storage provides durable, scalable object storage with configurable storage classes, geographic placement, access controls, encryption, lifecycle automation, and recovery features.

## Buckets

A [bucket](https://cloud.google.com/storage/docs/buckets) is the top-level Cloud Storage container. Every stored object belongs to a bucket, and each bucket name must be globally unique across Google Cloud.

```
Project
  |
  +-- Bucket
        |
        +-- Object
        +-- Object
        +-- Object
```

Cloud Storage supports two namespace models:

| Namespace                    | Structure                                    | Key Behavior                                                   |
| ---------------------------- | -------------------------------------------- | -------------------------------------------------------------- |
| Flat namespace               | All objects exist directly within the bucket | Apparent folders are object-name prefixes                      |
| Hierarchical namespace (HNS) | File system-like hierarchy                   | Provides true logical directories for data-intensive workloads |

With a flat namespace, an object displayed as:

`reports/2026/audit.json`

is still stored as a single object whose name contains the prefix `reports/2026/`.

With [Hierarchical Namespace](https://cloud.google.com/storage/docs/hns-overview), directories are represented more directly.

The namespace mode is chosen when the bucket is created and cannot be changed later.

Bucket creation also requires:

* storage location
* default storage class

Buckets can be managed through:

* Google Cloud console
* command-line tools
* APIs

## Access control

Cloud Storage supports several authorization mechanisms:

| Mechanism                            | Scope                           | Recommended Use              |
| ------------------------------------ | ------------------------------- | ---------------------------- |
| Identity and Access Management (IAM) | Bucket/project/higher hierarchy | Primary authorization model  |
| Uniform Bucket-Level Access (UBLA)   | Entire bucket                   | Recommended for most buckets |
| Access Control Lists (ACLs)          | Bucket or individual object     | Legacy fine-grained access   |

### IAM and role-based access control

Cloud Storage uses [IAM roles](https://cloud.google.com/storage/docs/access-control/iam-roles) to bundle permissions into reusable access levels.

Grant roles at the narrowest scope required.

```
Project-level role
   |
   +-- Bucket A
   +-- Bucket B
   +-- Bucket C

Bucket-level role
   |
   +-- Bucket A only
```

Bucket-level assignment is generally safer than project-level assignment when access is needed only for a single bucket.

#### Read-only roles

| Role                         | Capabilities                                                   |
| ---------------------------- | -------------------------------------------------------------- |
| Storage Object Viewer        | List, view, and download objects and object metadata           |
| Storage Legacy Bucket Reader | List objects and read bucket metadata, but not object contents |

Legacy roles predate modern IAM and cannot use IAM Conditions. :chatgpt-content-reference{index="0"}

#### Object management roles

| Role                   | Create | Read/List | Overwrite | Delete | Manage Object ACLs |
| ---------------------- | -----: | --------: | --------: | -----: | -----------------: |
| Storage Object Creator |    Yes |        No |        No |     No |                 No |
| Storage Object User    |    Yes |       Yes |       Yes |    Yes |                 No |
| Object Admin           |    Yes |       Yes |       Yes |    Yes |                Yes |

**Object Admin** controls objects but not bucket-level configuration such as IAM policies or lifecycle rules. :chatgpt-content-reference{index="1"}

#### Bucket management role

**Storage Admin** provides control over both the bucket and its contents, including:

* object CRUD operations
* IAM configuration
* lifecycle configuration
* default storage class
* bucket settings

:chatgpt-content-reference{index="2"}

#### Basic roles

Google Cloud basic roles such as **Owner**, **Editor**, and **Viewer** can affect Cloud Storage, but they also grant permissions across many unrelated Google Cloud services.

Prefer Cloud Storage-specific predefined roles to reduce excessive privilege.

### Access control lists

[Access Control Lists (ACLs)](https://cloud.google.com/storage/docs/access-control/lists) are the legacy per-resource authorization mechanism.

An ACL entry contains:

* principal
* resource
* access level

Typical ACL permission values include:

`READ`

`WRITE`

ACLs can be assigned directly to individual objects, allowing access decisions that differ object by object.

When UBLA is not enabled:

```
IAM allow
   OR
ACL allow
   |
   v
Access granted
```

A principal only needs one applicable allow path.

However:

```
IAM deny
   |
   v
Overrides ACL allow
```

IAM deny policies take precedence over ACL-based access.

### Uniform bucket-level access

[Uniform Bucket-Level Access](https://cloud.google.com/storage/docs/uniform-bucket-level-access) disables ACLs for a bucket and makes IAM the only authorization mechanism.

```
Without UBLA
IAM + ACLs
   |
   v
Multiple access models

With UBLA
IAM only
   |
   v
Single access model
```

Advantages:

* fewer authorization mechanisms to audit
* more consistent access controls
* reduced risk from object-level ACL mistakes
* simpler permission management

UBLA can be enforced through an organization policy constraint:

`storage.uniformBucketLevelAccess`

## Data protection and management

### Storage classes

[Storage classes](https://cloud.google.com/storage/docs/storage-classes) balance storage cost, retrieval cost, access frequency, and availability.

| Class    | Intended Access Pattern | Minimum Storage Duration | Retrieval Cost | Relative Storage Cost |
| -------- | ----------------------- | -----------------------: | -------------- | --------------------- |
| Standard | Frequent access         |              None stated | None           | Highest               |
| Nearline | Less than monthly       |                  30 days | Low            | Lower                 |
| Coldline | Less than quarterly     |                  90 days | Higher         | Lower                 |
| Archive  | Less than yearly        |                 365 days | Highest        | Lowest                |

#### Standard storage

Best suited to frequently accessed data such as:

* website assets
* active application content
* frequently used datasets

It provides low access latency and no retrieval fee.

#### Nearline storage

Designed for data accessed less than approximately once per month, such as backups.

Tradeoffs include:

* retrieval charges
* 30-day minimum storage duration
* lower storage cost

#### Coldline storage

Designed for data accessed less than approximately once per quarter.

Typical use:

* long-term backups
* disaster recovery data
* archives that remain occasionally accessible

#### Archive storage

Designed for data rarely retrieved, typically less than once per year.

Best suited to long-term preservation where storage cost matters more than frequent access.

### Bucket locations

[Bucket location](https://cloud.google.com/storage/docs/locations) affects latency, data residency, redundancy, availability, and transfer cost.

| Location Type | Redundancy                   | Cost Characteristic            | Main Use                   |
| ------------- | ---------------------------- | ------------------------------ | -------------------------- |
| Region        | Multiple zones in one region | Lowest                         | Localized workloads        |
| Dual-region   | Two selected regions         | Highest of the listed options  | Cross-region resilience    |
| Multi-region  | Broad geographic area        | Higher transfer considerations | Wide geographic redundancy |

#### Region

A regional bucket stores redundant copies across availability zones in one region.

Advantages:

* local latency
* lower cost
* no outbound transfer charge when accessed from the same region

Risk:

* entire-region disruption affects availability.

#### Dual-region

Stores data across two regions.

Advantages:

* cross-region redundancy
* higher resiliency
* no outbound transfer charge when accessed from either configured region

#### Multi-region

Stores data across a broad geography.

Primary advantage:

* widespread redundancy and availability

Tradeoff:

* outbound transfer charges apply.

### Data encryption

Cloud Storage uses [server-side encryption](https://cloud.google.com/storage/docs/encryption) by default.

| Encryption Model  | Key Ownership          | Management               | Control |
| ----------------- | ---------------------- | ------------------------ | ------- |
| Google-managed    | Google                 | Automatic                | Lowest  |
| Customer-managed  | Customer via Cloud KMS | Google Cloud KMS         | Higher  |
| Customer-supplied | Customer               | External to Google Cloud | Highest |

#### Google-managed

Google creates and manages encryption keys automatically.

Best for:

* low administrative overhead
* workloads without special key-management requirements

#### Customer-managed

[Customer-Managed Encryption Keys](https://cloud.google.com/storage/docs/encryption/customer-managed-keys) are maintained through [Cloud Key Management Service](https://cloud.google.com/kms/docs/key-management-service).

Provides control over:

* key permissions
* key rotation
* cryptographic configuration

```
Cloud Storage
     |
     v
Cloud KMS
     |
     v
Customer-managed key
```

#### Customer-supplied

[Customer-Supplied Encryption Keys](https://cloud.google.com/storage/docs/encryption/customer-supplied-keys) remain outside Google Cloud.

The customer supplies the encryption key during storage operations. Google retains only a hash after the operation rather than storing the supplied key.

This provides the greatest direct key control but also places greater key-management responsibility on the customer.

Client-side encryption can also be applied before data reaches Cloud Storage. Server-side encryption is still applied afterward.

### Bucket features

#### Soft delete

[Soft delete](https://cloud.google.com/storage/docs/soft-delete) retains deleted objects or buckets temporarily so they can be recovered.

Retention period:

`7–90 days`

```
Object
  |
  | delete
  v
Soft-deleted
  |
  +-- restore
  |
  +-- retention expires -> permanently deleted
```

Storage charges continue while soft-deleted data is retained.

Useful against:

* accidental deletion
* malicious deletion
* operator error

#### Object Versioning

[Object Versioning](https://cloud.google.com/storage/docs/object-versioning) preserves previous versions after an object is overwritten or deleted.

```
object.txt generation 1
          |
          | overwrite
          v
object.txt generation 2

generation 1 -> noncurrent
generation 2 -> current
```

Each version is identified using a **generation number**.

Useful for recovering from:

* accidental overwrite
* accidental deletion
* destructive application behavior

Object Versioning increases storage consumption because previous versions remain stored.

Object Versioning does **not** protect against complete bucket deletion unless soft delete is also enabled.

#### Object holds

[Object holds](https://cloud.google.com/storage/docs/object-holds) are metadata flags that prevent an object from being:

* deleted
* replaced

while the hold remains active.

Useful for:

* legal retention
* compliance requirements
* protecting critical objects
* preventing accidental deletion

#### Object Retention Lock and Bucket Lock

[Object Retention Lock](https://cloud.google.com/storage/docs/object-lock) and Bucket Lock enforce minimum retention periods and can support **Write Once Read Many (WORM)** requirements.

| State    | Behavior                                                       |
| -------- | -------------------------------------------------------------- |
| Unlocked | Retention policy can still be removed                          |
| Locked   | Retention policy becomes irreversible for the retention period |

Locked retention prevents protected data from being deleted or modified until the configured retention period expires.

#### Object Lifecycle Management

[Object Lifecycle Management](https://cloud.google.com/storage/docs/lifecycle) automatically applies actions based on object attributes.

Typical conditions include:

* object age
* storage class
* version state

Typical actions include:

* transition to a colder storage class
* delete the object

Example:

```
Object created
     |
     | age > threshold
     v
Move to colder class
     |
     | later lifecycle condition
     v
   Delete
```

Use lifecycle rules for:

* storage cost optimization
* automatic cleanup
* retention management
* stale-data removal

#### Cloud Storage Intelligence

[Cloud Storage Intelligence](https://cloud.google.com/storage/docs/storage-intelligence/overview) provides analytics and management capabilities for large storage environments.

Capabilities include:

* metadata analysis
* inventory reports
* usage analysis
* cost optimization
* security insights
* large-scale storage operations

Advanced capabilities require a Storage Intelligence subscription beyond standard storage charges.

## Public access

Cloud Storage buckets and individual objects can be intentionally or accidentally exposed to the internet.

Public access can be created through IAM by granting access to special principals:

`allUsers`

`allAuthenticatedUsers`

It can also occur through object ACLs when UBLA is disabled.

```
Bucket
  |
  +-- IAM: allUsers -> Object Viewer
  |
  v
Publicly readable
```

`allUsers` represents unauthenticated public access.

`allAuthenticatedUsers` represents users authenticated with a supported Google identity and should not be treated as private organizational access.

Public storage is appropriate only when the data is intended for unrestricted consumption.

### Prevention

| Control                  | Effect                               | Limitation                                                                              |
| ------------------------ | ------------------------------------ | --------------------------------------------------------------------------------------- |
| Public Access Prevention | Blocks public IAM and ACL grants     | Must be enforced at an appropriate scope                                                |
| UBLA                     | Removes object ACLs                  | IAM configuration can still expose a bucket if public access is not otherwise prevented |
| Least-privilege IAM      | Limits authorized principals         | Requires accurate role and scope design                                                 |
| Organization policy      | Enforces controls across descendants | Broad changes can affect many projects                                                  |

[Public Access Prevention](https://cloud.google.com/storage/docs/public-access-prevention) blocks grants to:

`allUsers`

`allAuthenticatedUsers`

It can be configured directly on a bucket or inherited from a parent resource.

Organization policy constraint:

`storage.publicAccessPrevention`

For environments where public storage is not required, enforcing Public Access Prevention at the project, folder, or organization level provides stronger protection than relying on individual bucket configuration.

## Monitoring Cloud Storage

Cloud Storage security monitoring primarily uses:

* Cloud Audit Logs
* storage access/usage logs
* Pub/Sub notifications

### Cloud Audit Logs

[Cloud Audit Logs](https://cloud.google.com/storage/docs/audit-logging) records Google Cloud API activity.

#### Admin Activity

Cloud Storage Admin Activity logs include:

| Indicator                                 | Source         | Meaning                                   |
| ----------------------------------------- | -------------- | ----------------------------------------- |
| Access-policy modification                | Admin Activity | IAM or other access configuration changed |
| Bucket create/read/update/delete activity | Admin Activity | Bucket-level operation occurred           |
| Bucket relocation                         | Admin Activity | Bucket placement changed                  |
| Soft-delete restoration                   | Admin Activity | Deleted storage was restored              |

:chatgpt-content-reference{index="3"}

#### Data Access

Data Access audit logs provide object-level visibility.

They can record object operations such as:

* create
* read
* update
* delete

These are useful for investigating access to sensitive object data.

### Storage logs

Public principal access involving:

`allUsers`

or:

`allAuthenticatedUsers`

does not generate normal audit-log records in the same way as authenticated principal access.

Storage access logs can provide additional visibility for these cases.

Where possible, Cloud Audit Logs remain the preferred centralized logging mechanism.

### Pub/Sub service

Cloud Storage can publish event notifications to [Pub/Sub](https://cloud.google.com/pubsub/docs/overview).

Relevant events include:

* object creation
* object update
* object deletion

Example event:

`OBJECT_DELETE`

Event-driven workflow:

```
Object deleted
      |
      v
Cloud Storage notification
      |
      v
Pub/Sub topic
      |
      v
 Subscriber
      |
      v
Automated action
```

A Cloud Run function could subscribe to deletion events and remove related derived data when the original object is deleted.

***
