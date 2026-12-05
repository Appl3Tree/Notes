# Google Cloud Basics: Introduction to the Console

## Summary

The [Google Cloud console](https://console.cloud.google.com/) is the browser-based interface for viewing, configuring, and managing Google Cloud projects and resources. Effective use depends on understanding project context, service navigation, resource pages, operational dashboards, and permission boundaries.

## Prerequisites

## Accessing the console

The Google Cloud console is available through a modern browser at:

`console.cloud.google.com`

Authentication normally requires a Google-associated identity with valid credentials.

Typical organizational identity syntax:

`<user-name>@<your-organization-domain>`

Human identities are stored in a tenant such as a Google Workspace or Google Cloud Identity account. The tenant has a one-to-one relationship with a Google Cloud organization.

Federated authentication can also be used. In that model, Google redirects authentication to an external identity provider such as Microsoft Entra ID before granting access to the console.

```
User
 |
 v
Google sign-in
 |
 +--> Native Google authentication
 |
 +--> Federated identity provider
          |
          v
     Authentication
          |
          v
   Google Cloud console
```

## Welcome to the console

The Google Cloud homepage is the primary landing page after authentication. It provides project selection, service navigation, search, operational controls, and shortcuts into frequently used resources.

| Console Element              | Purpose                                                                    |
| ---------------------------- | -------------------------------------------------------------------------- |
| Navigation menu              | Opens Google Cloud services and allows commonly used services to be pinned |
| Project picker               | Changes the active project context                                         |
| Global search bar            | Searches services, resources, and documentation                            |
| Notifications center         | Shows status and progress for asynchronous operations                      |
| Cloud Shell                  | Opens an in-browser command-line environment                               |
| Account information          | Shows the active identity and sign-out controls                            |
| Project header               | Shows the current project name, project number, and project ID             |
| Dashboard / Cloud Hub links  | Opens project-level status and operational views                           |
| Quick actions / quick access | Shortcuts to common operations and frequently used services                |
| All products                 | Lists Google Cloud and partner products                                    |

The **selected project is significant** because many service pages display only resources associated with the current project. :chatgpt-content-reference{index="1"}

Project identifiers may also be required by commands and Application Programming Interface (API) calls:

| Identifier     | Purpose                                                                |
| -------------- | ---------------------------------------------------------------------- |
| Project name   | Human-readable project label                                           |
| Project ID     | Globally unique string identifier commonly used by tools and APIs      |
| Project number | Numeric project identifier used by some Google Cloud services and APIs |

Cloud Shell provides browser-based access to Google Cloud command-line tools without requiring a local CLI installation.

```
Google Cloud console
        |
        +-- Project picker
        |
        +-- Navigation
        |
        +-- Search
        |
        +-- Cloud Shell
        |
        +-- Notifications
        |
        +-- Project metadata
```

### The project dashboard

The project dashboard provides a consolidated operational view of the selected project.

| Component                       | Information                                          |
| ------------------------------- | ---------------------------------------------------- |
| Compute Engine metrics          | Project-wide metrics such as CPU utilization         |
| API request metrics             | Request volumes or rates                             |
| Billing                         | Estimated recent project charges                     |
| Google Cloud Platform status    | Service-impacting Google Cloud incidents             |
| Monitoring                      | Resource health and monitoring data                  |
| Error Reporting                 | Application and resource errors                      |
| News                            | Google Cloud product changes                         |
| Getting Started / Documentation | Links to common procedures and service documentation |

The dashboard is useful for quickly determining whether a project's resources are healthy, active, generating errors, or incurring unexpected usage. :chatgpt-content-reference{index="2"}

It can be reached through **Cloud overview** in the navigation menu.

### Cloud Hub

[Cloud Hub](https://cloud.google.com/hub/docs/overview) aggregates operational information from several Google Cloud data sources to provide a centralized view of application and infrastructure health.

| Data                       | Operational Use                                              |
| -------------------------- | ------------------------------------------------------------ |
| Google Cloud incidents     | Identify unexpected provider-side issues affecting resources |
| Upcoming maintenance       | Identify planned events that may affect availability         |
| Request volume             | Detect traffic or workload changes                           |
| Error rates                | Identify failing services or degraded applications           |
| Monitoring alerts          | Surface resource or application health problems              |
| Quotas and resource limits | Identify capacity or API-rate limits approaching exhaustion  |
| Support cases              | Track support requests and their progress                    |

Google Cloud quotas may limit:

* the number of a particular resource type
* resources within a project
* resources within a region
* API request rates

Cloud Hub can be used to identify whether current usage is approaching one of these limits. :chatgpt-content-reference{index="3"}

## Navigating the console

The navigation menu is persistent throughout the Google Cloud console and provides access to individual services and their subpages.

Typical navigation path:

```
Navigation menu
      |
      v
Service
      |
      v
Service page
      |
      v
Resource list
      |
      v
Specific resource
```

Selecting a service name normally opens its default overview page. Hovering over the service can expose more specific pages.

Example:

```
Compute Engine
      |
      +-- VM instances
      +-- Instance groups
      +-- Disks
      +-- Images
      +-- Snapshots
```

The global search bar can also be used to navigate directly to:

* services
* specific service pages
* individual resources
* documentation

Service pages commonly contain several recurring interface elements.

| Element        | Purpose                                                   |
| -------------- | --------------------------------------------------------- |
| Sidebar menu   | Navigates between pages belonging to the current service  |
| Command bar    | Provides actions relevant to the current page             |
| Tabs           | Separates related information, metrics, or resource views |
| Resource table | Lists resources and key properties                        |

For a Compute Engine **VM instances** page, the command bar can contain actions such as:

* **Create instance**
* **Import VM**
* **Refresh**

The available actions depend on the current service and page.

An instance list can expose attributes such as:

* instance name
* state
* zone
* public IP address
* configuration metadata

An **Observability** tab can expose measurements such as:

* CPU utilization
* network traffic
* memory utilization

:chatgpt-content-reference{index="4"}

Resource pages follow the same general model but focus on a single object.

```
Service page
     |
     | select resource
     v
Resource page
     |
     +-- Command bar
     |     +-- Edit
     |     +-- Reset
     |     +-- Stop
     |
     +-- Details
     +-- Monitoring / Observability
     +-- Other resource-specific tabs
```

The **Details** tab exposes the resource's current attributes and configuration. Other tabs provide resource-specific metrics, relationships, logs, or management options.

### Project picker

The project picker controls which Google Cloud project is currently active in the console.

Projects can be searched using:

* project name
* project number
* project ID

The picker also reflects the Google Cloud resource hierarchy:

```
Organization
 |
 +-- Folder
 |    |
 |    +-- Child Folder
 |         |
 |         +-- Project
 |
 +-- Project
```

Projects may exist directly beneath the organization or within nested folders.

Selecting a different project changes the resource context displayed by most Google Cloud service pages.

{% hint style="info" %}
The project picker only shows objects the current identity is authorized to view. Missing projects or folders can therefore indicate an Identity and Access Management (IAM) visibility restriction rather than an absent resource.
{% endhint %}

## Permissions and privileges

Google Cloud access follows a **deny-by-default** model. Users receive only permissions explicitly granted through Identity and Access Management (IAM), supporting the principle of least privilege.

```
Default access
     |
     v
No permission
     |
     +-- IAM role granted
             |
             v
       Allowed actions
```

A user's console experience therefore depends on assigned privileges. Insufficient authorization can prevent the identity from:

* listing resources
* opening service pages
* creating resources
* modifying resources
* deleting resources
* viewing projects or folders

A permission error does not necessarily indicate a platform failure. It can indicate that the requested operation is outside the identity's authorized scope.

| Symptom                            | Likely Cause                                          | Verification Method                              | Resolution                                       |
| ---------------------------------- | ----------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------ |
| Resource or page is not visible    | Missing list/get permission                           | Review IAM roles on the relevant hierarchy level | Grant the required least-privilege role          |
| Create or edit action fails        | Missing create/update permission                      | Inspect the denied permission in the error       | Assign an appropriate role                       |
| Project absent from project picker | No permission to view the project or parent hierarchy | Verify IAM membership and project access         | Grant project/folder visibility as required      |
| Delete operation denied            | Identity lacks destructive permissions                | Check IAM policy and assigned role               | Grant only if deletion is operationally required |

***
