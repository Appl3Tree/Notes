# Microsoft Azure Basics: Navigating the Web Portal

## Summary

The Azure web portal ([portal.azure.com](https://portal.azure.com)) is the main graphical interface for viewing and configuring [Microsoft Azure](https://azure.microsoft.com) resources and resource groups. This lab covers logging in, navigating services, and interacting with resources.

## Prerequisites

Familiarity with Azure fundamental concepts is expected (covered in the lab "Microsoft Azure Basics: Fundamental Concepts", difficulty 1 of 9, 15 minutes)

## Accessing the portal

Log in to the Azure portal at `portal.azure.com` from any modern browser. Identities are managed by [Microsoft Entra ID](https://www.microsoft.com/security/business/identity-access/microsoft-entra-id) (formerly Azure Active Directory) and stored in a tenant.

| Item                  | Format                    | Example                           |
| --------------------- | ------------------------- | --------------------------------- |
| Username              | `username@domain`         | `user01@acmecorp.onmicrosoft.com` |
| Default tenant domain | `<name>.onmicrosoft.com`  | `acmecorp.onmicrosoft.com`        |
| Custom tenant domain  | Organization-owned domain | `MailOps.net`                     |

## Welcome to the portal

The portal homepage (landing page) contains six components. The landing page can be [changed to a custom dashboard](https://learn.microsoft.com/en-us/azure/azure-portal/set-preferences#startup-page) with graphs and metrics for monitoring resources.

| Component             | Purpose                                                                                                                                                                                                                                  |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Portal menu (sidebar) | Navigate between services; includes a customizable favorites section                                                                                                                                                                     |
| Global search         | Find services, resources, and documentation                                                                                                                                                                                              |
| Controls              | Top-bar controls, including the notifications center (bell icon) for progress updates such as resource creation completing, and Cloud Shell, an in-browser Command-Line Interface (CLI) for running Azure CLI commands against resources |
| Account information   | Shows the signed-in identity and the tenant                                                                                                                                                                                              |
| Services panel        | Shortcuts to commonly used services                                                                                                                                                                                                      |
| Resources panel       | Recently used resources with direct links                                                                                                                                                                                                |

## Navigating the portal

Global search is usually the fastest route to any service or resource. A service page lists that service's resources (for example, the Virtual machines page lists virtual machines). Most service and resource pages share the same layout elements.

| Element                   | Location                      | Contents                                                                                                             |
| ------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Command bar               | Top of the page               | Service or resource-specific actions. On Virtual machines: create, refresh, start, restart, stop (for a selected VM) |
| Resource blade            | Resource configuration page   | Attributes and actions for one resource                                                                              |
| Resource menu (left pane) | Left side of a resource blade | Access control, tagging, settings, monitoring                                                                        |
| Tabs                      | Within a resource blade       | Views related to the resource (see below)                                                                            |

Tabs shown on a virtual machine blade:

| Tab             | Shows                                 |
| --------------- | ------------------------------------- |
| Properties      | Resource attributes                   |
| Monitoring      | Metrics and health for the resource   |
| Capabilities    | Optional features, for example Backup |
| Recommendations | Best-practice guidance                |
| Tutorials       | Material related to the resource type |

### Blades

{% hint style="info" %}
A [blade](https://learn.microsoft.com/en-us/style-guide/a-z-word-list-term-collections/b/blade) is any pane in the portal. Actions inside a blade can open further blades, which appear left to right. For example, selecting Create in a command bar opens a configuration blade to the right.
{% endhint %}

Example chain for adding a subnet to a virtual network:

```
Virtual networks     acmecorp-us          Subnets            Add subnet
(service page)  -->  (resource blade) --> (resource menu) --> (command bar: Subnet)
                                                              opens blade on the right
```

## Permissions and privileges

Azure permissions are deny-all by default, following the principle of least privilege. Lab identities are granted only the service access and list, create, edit, and delete permissions required for the lab. Any action outside that scope returns an error message.

## Friendly names and unique identifiers

Many resources carry both a friendly name (display name) and a unique identifier. Unique identifiers are used for programmatic access and are unique within a resource group, subscription, tenant, or globally depending on the resource type. Friendly names simplify portal navigation.

## Resources

* [Azure portal documentation](https://learn.microsoft.com/en-us/azure/azure-portal/azure-portal-overview)
* [Microsoft Style Guide: Blade](https://learn.microsoft.com/en-us/style-guide/a-z-word-list-term-collections/b/blade)

***
