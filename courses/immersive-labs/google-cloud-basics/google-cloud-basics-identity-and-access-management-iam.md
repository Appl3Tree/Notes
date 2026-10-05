# Google Cloud Basics: Identity and Access Management (IAM)

## Summary

[Google Cloud Identity and Access Management (IAM)](https://cloud.google.com/iam/docs/overview) separates **authentication** from **authorization**. Human users and workloads authenticate as principals, then IAM determines which resources and actions those principals are authorized to access.

```
Principal
   |
   v
Authentication
   |
   v
IAM authorization
   |
   +-- Role
   |    |
   |    +-- Permission
   |    +-- Permission
   |
   v
Resource
```

## Identities in Google Cloud

[Google Cloud identities](https://cloud.google.com/iam/docs/google-identities) are **principals** that can authenticate and receive IAM permissions.

| Identity Category | Examples                                             | Typical Use                                          |
| ----------------- | ---------------------------------------------------- | ---------------------------------------------------- |
| Human user        | Managed Google account, federated employee identity  | Interactive administration                           |
| Workload identity | Application, automation, container, compute workload | Machine-to-machine access                            |
| Service account   | Google Cloud-managed workload identity               | Applications and Google Cloud resources              |
| Service agent     | Google-managed service account                       | Allows Google Cloud services to operate on resources |

### User identities

Human identities can use managed Google identities or federation through an external Identity Provider (IdP).

#### Managed user accounts

Managed user accounts are created in [Google Cloud Identity](https://cloud.google.com/identity) or [Google Workspace](https://workspace.google.com/).

Key properties:

* Represent human users.
* Identified by an email address associated with the organization's domain.
* User lifecycle and authentication configuration are handled by Cloud Identity or Workspace rather than directly by Google Cloud IAM.
* The resulting identity can be assigned IAM roles in Google Cloud.

Example identity:

`user01@AcmeCorp.local`

#### Federated identities

Federation lets identities maintained by an external IdP authenticate to Google Cloud using existing enterprise credentials.

Common IdPs include:

* Microsoft Entra ID
* Okta

Two approaches are relevant:

| Approach                                                                                         | Identity Handling                                                                 | Key Characteristic                                               |
| ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Federated sign-in through Cloud Identity / Workspace                                             | External identity authenticates through the organization's Google identity tenant | Supports enterprise Single Sign-On (SSO)                         |
| [Workforce Identity Federation](https://cloud.google.com/iam/docs/workforce-identity-federation) | External users and groups authenticate directly through an external IdP           | Avoids synchronizing external identities into a Google directory |

Workforce Identity Federation can authorize external identities directly through IAM rather than maintaining duplicate directories.

### Workload identities

[Workload identities](https://cloud.google.com/iam/docs/workload-identities) represent non-human principals such as:

* applications
* automated scripts
* virtual machines
* containers
* Kubernetes workloads

Workloads can authenticate using either:

* **Workload Identity Federation**
* **service accounts**

[Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation) allows external workloads to obtain Google Cloud access without maintaining long-lived Google service-account credentials.

```
External workload
       |
       v
External IdP
       |
       v
Workload Identity Federation
       |
       v
Temporary Google Cloud identity
       |
       v
IAM-authorized resource access
```

#### Service accounts

[Service accounts](https://cloud.google.com/iam/docs/service-account-overview) are Google Cloud workload identities managed through IAM rather than Google Workspace.

Applications and compute resources can operate as a service account and inherit the permissions assigned to it.

Example:

```
Compute Engine VM
       |
       | assumes / uses
       v
Service Account
       |
       | Storage read permission
       v
Cloud Storage bucket
```

This lets an application retrieve storage objects without embedding a human user's credentials.

Service accounts are associated with projects. Cross-project use requires explicit configuration rather than being automatically permitted.

**Authentication methods**

| Method                       | Security Characteristic              | Preferred Use                        |
| ---------------------------- | ------------------------------------ | ------------------------------------ |
| Short-lived access token     | Temporary credential                 | Preferred for Google Cloud workloads |
| Workload Identity Federation | Avoids persistent Google credentials | Preferred for external workloads     |
| Service-account key          | Long-lived credential                | Avoid where possible                 |

Service-account keys are a security risk because they are long-lived credentials that can be copied, leaked, or retained outside the intended environment.

A workload running in Google Cloud can obtain short-lived credentials dynamically. A Compute Engine workload, for example, can obtain credentials through the instance metadata service.

#### Service agents

[Service agents](https://cloud.google.com/iam/docs/service-account-types#service-agents) are specialized service accounts used internally by Google Cloud services.

They are commonly created automatically when a service or API requiring one is enabled.

Example relationship:

```
Cloud service
     |
     | operates as
     v
Service agent
     |
     | IAM permissions
     v
Project resources
```

A service agent's permissions allow the associated Google Cloud service to act on resources on the user's behalf.

Service-agent roles can contain broad permissions. Avoid assigning service-agent-specific roles to ordinary users, groups, or unrelated workloads because this can grant unexpectedly powerful access.

## Components of IAM

Google Cloud IAM authorization centers on three components:

| Component | Meaning                         |
| --------- | ------------------------------- |
| Principal | Identity receiving access       |
| Role      | Collection of permissions       |
| Resource  | Object the permissions apply to |

```
Principal + Role + Resource = Role binding
```

### Roles

A **permission** represents one allowed action. Permissions commonly follow:

`service.resource.verb`

Example:

`storage.buckets.create`

A permission cannot normally be assigned directly to a principal. Permissions are grouped into **roles**, which are then assigned.

Google Cloud provides three major role types. :chatgpt-content-reference{index="0"}

| Role Type  | Scope                                                       | Security Consideration                          |
| ---------- | ----------------------------------------------------------- | ----------------------------------------------- |
| Basic      | Broad permissions across many services                      | Avoid where possible due to excessive privilege |
| Predefined | Google-maintained permissions for common service activities | Usually preferred for standard workloads        |
| Custom     | Administrator-selected permission set                       | Useful when predefined roles remain too broad   |

#### Basic roles

Basic roles include highly privileged legacy roles such as:

* Owner
* Editor
* Viewer

They generally violate least-privilege principles because their permission sets are very broad.

#### Predefined roles

Predefined roles target specific service functions.

Example:

**Storage Object User** includes permissions required to:

* create storage objects
* delete objects
* read objects
* list objects

#### Custom roles

Custom roles let administrators construct an exact permission set.

They are useful when:

* predefined roles contain unnecessary privileges
* one role needs permissions spanning multiple services
* a tightly controlled administrative function must be delegated

### Resources

IAM roles are bound at a specific resource level.

The hierarchy is:

```
Organization
     |
     v
  Folder
     |
     v
  Project
     |
     v
  Resource
```

Resources are contained in projects, projects may be contained in folders, and folders ultimately belong to an organization. :chatgpt-content-reference{index="1"}

A **role binding** associates:

* one or more principals
* a role
* a resource scope

Each resource has an **allow policy** containing its role bindings.

When a principal performs an API operation, IAM evaluates the relevant policies to determine whether the requested action is authorized.

#### Policy inheritance

Allow policies inherit downward through the resource hierarchy.

```
Organization policy
       |
       v
    Folder
       |
       v
    Project
       |
       v
    Resource
```

A role granted at the folder level can therefore affect every project and resource below that folder.

This makes **scope** a critical IAM security decision. A highly privileged role granted too high in the hierarchy can expose many unrelated resources.

## IAM security

Google Cloud IAM is **deny by default**. A principal cannot perform an action unless the effective policies grant the required permission.

Primary IAM security controls include:

| Control                            | Purpose                                         |
| ---------------------------------- | ----------------------------------------------- |
| Deny policies                      | Explicitly prohibit permissions                 |
| Principal Access Boundary policies | Restrict which resources a principal can access |
| IAM Conditions                     | Add attribute-based requirements to access      |
| Privileged Access Manager          | Provide temporary privileged access             |
| Organization policies              | Enforce configuration guardrails                |
| IAM recommender                    | Identify unnecessary permissions                |
| Policy Analyzer                    | Audit effective role bindings                   |
| Policy Troubleshooter              | Explain why access succeeds or fails            |

### Deny policies

[Deny policies](https://cloud.google.com/iam/docs/deny-overview) explicitly block specified principals from performing specified actions.

Key behavior:

* Can apply at the **organization**, **folder**, or **project** level.
* Cannot be attached directly to individual resources.
* **Deny takes precedence over allow.**
* Conditions can be added for exceptions or contextual enforcement.

```
Allow policy: permission granted
             +
Deny policy: permission denied
             |
             v
         ACCESS DENIED
```

Deny policies provide organization-wide guardrails even when another policy would otherwise grant the permission.

Example use:

> Deny updates to sensitive resources unless the request satisfies an authentication requirement such as multi-factor authentication.

### Principal access boundary (PAB) policies

[Principal Access Boundary (PAB) policies](https://cloud.google.com/iam/docs/principal-access-boundary-policies) define the maximum resource boundary within which a principal can exercise permissions.

A PAB can constrain a principal to resources belonging to a specific organizational boundary.

```
Principal
   |
   v
  PAB
   |
   +-- AcmeCorp resources      -> potentially accessible
   |
   +-- External organization  -> blocked
```

Security uses include:

* preventing access outside an organization's resource boundary
* limiting data exfiltration opportunities
* reducing phishing-related cross-organization abuse
* constraining privilege escalation

A role may theoretically grant broad access, but the PAB limits where that authority can actually be exercised.

### IAM Conditions

[IAM Conditions](https://cloud.google.com/iam/docs/conditions-overview) add attribute-based access control to IAM policy rules.

Conditions can be attached to:

* allow policies
* deny policies
* PAB policies

Conditions can evaluate attributes such as: :chatgpt-content-reference{index="2"}

| Attribute             | Example Use                               |
| --------------------- | ----------------------------------------- |
| MFA status            | Require MFA for privileged actions        |
| Device security state | Permit access only from managed devices   |
| Source network        | Restrict operations to corporate networks |
| Request time          | Restrict access to approved time windows  |

IAM Conditions enable contextual authorization rather than relying only on identity and static role membership.

#### Limitations

IAM Conditions cannot be used with:

* legacy basic roles such as **Owner** or **Editor**
* `allUsers`
* `allAuthenticatedUsers`

#### `modifiedGrantsByRole`

`modifiedGrantsByRole` is useful when delegating IAM administration.

For an IAM grant or revoke operation, it identifies which roles would be modified.

Administrators can use this value in conditions to restrict which roles a delegated IAM administrator is permitted to assign.

```
Delegated IAM administrator
          |
          | may assign
          v
Approved low-risk roles
          |
          X
Privileged roles
```

This allows limited IAM delegation without allowing unrestricted privilege escalation.

### Privileged Access Manager (PAM)

[Privileged Access Manager (PAM)](https://cloud.google.com/iam/docs/pam-overview) provides auditable **Just-in-Time (JIT)** privileged access.

PAM uses **entitlements**.

An entitlement defines: :chatgpt-content-reference{index="3"}

| Element             | Purpose                                 |
| ------------------- | --------------------------------------- |
| Eligible principals | Who can request elevated access         |
| Roles               | Which privileges can be granted         |
| Approvers           | Who can authorize the elevation         |
| Maximum duration    | How long elevated access remains active |

```
No privileged access
        |
        v
Request entitlement
        |
        v
    Approval
        |
        v
Temporary role grant
        |
        v
Privilege expires
```

PAM reduces reliance on permanent administrative privileges and provides auditability for elevated access.

Common uses:

* production administration
* emergency access
* time-limited privileged maintenance
* sensitive resource operations

### Organization policies

[Organization Policy Service](https://cloud.google.com/resource-manager/docs/organization-policy/overview) enforces centralized constraints on how Google Cloud resources may be configured.

Unlike IAM, which primarily controls **who can perform actions**, organization policies constrain **what configurations are permitted**.

| IAM                              | Organization Policy                |
| -------------------------------- | ---------------------------------- |
| Controls principal authorization | Controls resource configuration    |
| Grants or denies actions         | Enforces organizational guardrails |
| Identity-centric                 | Configuration-centric              |

Organization policy can enforce requirements such as:

* disabling service-account key creation
* restricting allowed services
* limiting permitted resource locations
* enforcing company-wide configuration standards

Each policy contains:

* one constraint
* one or more rules

A constraint can evaluate:

| Property           | Example                     |
| ------------------ | --------------------------- |
| Action             | Allow / deny                |
| Resource type      | VM, bucket, service account |
| Method             | Create, update, delete      |
| Resource attribute | `resource.location`         |

Rules determine when the constraint applies.

Example:

> Enforce a constraint only on resources tagged `production`.

Organization policies can be applied at:

* organization
* folder
* project

Their effects propagate to descendant resources through inheritance.

### Role recommendations

[Active Assist](https://cloud.google.com/recommender/docs/whatis-activeassist) generates recommendations for improving areas such as cost, security, performance, reliability, and manageability.

The **IAM recommender** analyzes existing role usage to identify excessive permissions.

Possible recommendations include:

* remove an unused role
* replace a broad role with a narrower one
* remove unused permissions

Its purpose is to move IAM assignments closer to the **principle of least privilege**.

### Policy Analyzer

[IAM Policy Analyzer](https://cloud.google.com/policy-intelligence/docs/policy-analyzer-overview) audits allow policies to determine effective access.

Queries can specify: :chatgpt-content-reference{index="4"}

* principal
* role
* resource

The result identifies matching role bindings across the selected scope.

Use cases include:

* determine who can access a resource
* determine what a principal can access
* identify excessive access
* find unused role bindings
* identify duplicated permissions
* distinguish direct grants from inherited grants

Example:

```
Question:
Which principals can access resource X?

Policy Analyzer
      |
      +-- Direct role binding
      |
      +-- Folder-inherited role
      |
      +-- Organization-inherited role
```

### Policy Troubleshooter

[IAM Policy Troubleshooter](https://cloud.google.com/policy-intelligence/docs/troubleshoot-access) explains why a principal is allowed or denied a specific action.

Inputs:

| Input      | Meaning                  |
| ---------- | ------------------------ |
| Principal  | Identity being evaluated |
| Resource   | Target resource          |
| Permission | Requested action         |

It evaluates relevant:

* Principal Access Boundary policies
* deny policies
* allow policies

The output explains whether access is permitted and which policies produced the result.

Use it for:

* investigating permission-denied errors
* determining why unexpected access is allowed
* identifying the minimum required permission
* validating least-privilege designs

## IAM in the Google Cloud console

### Role bindings

Project-level IAM role bindings are managed through:

**IAM & Admin → IAM → Allow → Grant access**

A role binding requires:

1. Select one or more principals.
2. Select one or more roles.
3. Optionally configure IAM Conditions.
4. Save the binding.

For an individual resource, use that resource's **Permissions** page and grant access at the resource scope.

The resource scope matters:

```
Project binding
    |
    +-- affects project resources

Resource binding
    |
    +-- affects only that resource
```

Prefer the narrowest scope that satisfies the operational requirement.

### Custom roles

Custom roles can be created through:

**IAM & Admin → Roles → Create role**

A custom role requires:

* title
* role ID
* selected permissions

The role ID must be unique within its applicable scope.

Custom roles are appropriate when predefined roles cannot satisfy least privilege without granting unnecessary capabilities.

***
