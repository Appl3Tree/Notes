# Microsoft Azure Basics: Logic Apps

## An overview of Logic Apps in Azure

[Azure Logic Apps](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-overview) builds workflows that automate processes across Azure, the Microsoft ecosystem, and external systems, using built-in connectors instead of code. Workflows run on managed infrastructure. Each workflow starts with a single trigger, then runs actions that either control flow internally (for loops, conditions) or act on connected services. A run ends in success or failure, and each run's history shows status, inputs, and outputs.

Workflows are built in a no-code designer pane or in a code view that exposes the workflow JSON, which suits local development in an IDE such as Visual Studio Code.

```
Trigger (HTTP request)
         |
         v
Action (create storage blob)
         |
         v
      Condition
   |             |
 true          false
   |             |
   v             v
Send Service   Invoke
Bus message    function
   |             |
   +------+------+
          v
         End
```

Logic Apps also offer [automation tasks](https://learn.microsoft.com/en-us/azure/logic-apps/create-automation-tasks-azure-resources) (preview as of early 2024): fully managed Logic Apps for common Storage Account and Virtual Machine jobs, such as deleting old blobs or starting and stopping VMs on a schedule.

### Logic App service models

See the [full comparison of service models](https://learn.microsoft.com/en-us/azure/logic-apps/single-tenant-overview-compare).

| Attribute                                        | Consumption (multi-tenant)                                                                                                            | Standard (single-tenant)                                                                                                          |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Workflows per app                                | One                                                                                                                                   | Multiple                                                                                                                          |
| Infrastructure                                   | Shared with other Microsoft Entra tenants                                                                                             | Shared only within your tenant                                                                                                    |
| Pricing                                          | Pay per workflow run                                                                                                                  | Resources shared across workflows; better cost and performance at scale                                                           |
| Noisy neighbor risk                              | Yes, can affect performance and is an issue in high-security industries                                                               | No                                                                                                                                |
| Local development                                | No; must develop against running Azure resources, because Azure Resource Manager templates bundle app and infrastructure provisioning | Yes, in VS Code; runtime and workflows package separately from infrastructure                                                     |
| Connectors                                       | Smaller range; managed only for services like blobs                                                                                   | Wider range of built-in connectors; built-in and managed both available                                                           |
| Virtual network and private endpoint integration | Not possible                                                                                                                          | Possible                                                                                                                          |
| Data residency                                   | Data duplicated into the paired region (redundancy, but can break residency requirements)                                             | Data stays in one region                                                                                                          |
| Runtime control                                  | None                                                                                                                                  | Runtime and performance settings configurable                                                                                     |
| Stateful workflows                               | No                                                                                                                                    | Yes (stateless by default); can use data from other events, store data externally, run asynchronously, and resume after an outage |

See [portability differences](https://learn.microsoft.com/en-us/azure/logic-apps/single-tenant-overview-compare#portability-and-flexibility).

## The components of a Logic App

| Component             | Description                                                                                                                                                                                    |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Logic App and runtime | The base resource. Its type sets workflow count, pricing, and performance. Each app uses one runtime, tied to the service model, which defines the available triggers, actions, and connectors |
| Workflow              | A JSON configuration defining actions started by one trigger, including input and output mappings, for loops, conditions, and the connector for each action                                    |
| Connectors            | Triggers or actions that make up a workflow                                                                                                                                                    |

### Triggers and actions

| Type    | Role                                                       | Examples                                                                                                 |
| ------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Trigger | Entry point; defines the condition for a run               | Schedule (a time or interval), HTTP request received, polling a resource (new blob in a storage account) |
| Action  | Runs after the trigger on data moving through the workflow | Create a blob, invoke a function, send an email, evaluate a condition                                    |

### Connector types

Available types depend on the service model. For example, Standard apps can use built-in and managed connectors for blobs, while Consumption apps can only use the managed one.

| Type                                                                                   | Behavior                                                                                                                                                                                                                          | Examples                                                                                            |
| -------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| [Built-in](https://learn.microsoft.com/en-us/azure/connectors/built-in)                | Runs natively inside Logic Apps; typically better pricing and performance. See the [Consumption vs Standard list](https://learn.microsoft.com/en-us/azure/connectors/built-in#built-in-connectors-in-consumption-versus-standard) | Schedule and request triggers, workflow control, inline code, Functions, Service Bus, Storage Blobs |
| [Managed](https://learn.microsoft.com/en-us/azure/connectors/managed)                  | Provided by Azure as proxies or wrappers around a target service's API                                                                                                                                                            | Office 365, OneDrive, Salesforce, IBM MQ                                                            |
| [Custom](https://learn.microsoft.com/en-us/azure/logic-apps/custom-connector-overview) | Built by you to call REST or SOAP APIs that no provided connector covers                                                                                                                                                          | In-house services                                                                                   |

### Connections

Most [connectors](https://learn.microsoft.com/en-us/azure/connectors/introduction#connection-permissions) need permission to reach the target service. A connection stores that authentication and can be shared across workflows in the same Logic App.

| Method                                                                                                                          | Security notes                                                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| [Managed identity](https://learn.microsoft.com/en-us/azure/logic-apps/create-managed-service-identity?tabs=consumption)         | Assigned at app or connector level for Microsoft Entra ID-protected resources; most secure because no credentials are stored in the Logic App |
| Access keys or [connection strings](https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string) | Hardcoded secrets, used by connectors to resources such as Storage Accounts                                                                   |

## Working with Logic Apps

### Creating Logic Apps and workflows

Create an app from the Logic Apps service with **Add** in the command bar. Set name, region, resource group, and service model; Standard also asks for storage type, networking access, and monitoring.

| Task                      | Consumption                                                            | Standard                                          |
| ------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------- |
| Designer location         | Logic App resource menu: **Development Tools**, **Logic App Designer** | **Workflows**, select workflow, **Designer**      |
| Add a workflow            | Single workflow only                                                   | Add from **Workflows** blade                      |
| Edit an existing workflow | **Overview**, **Edit** in command bar                                  | Open designer, change, save                       |
| JSON view                 | **Logic App Code View**                                                | **Code** section                                  |
| Connections blade         | **API connections**                                                    | **Connections**                                   |
| Run history               | **Overview**, **Run history** tab on the app                           | **Overview**, **Run history** tab on the workflow |

Changes take effect only after **Save**. Opening a run shows each connector's inputs and outputs and where an error occurred.

{% hint style="info" %}
Dynamic content passes data between steps. Click a field, then the lightning bolt, to insert an earlier step's output. For example, an RSS trigger outputs `Item`, which a later step can send to an Azure Function. To transform a value first, click the **fx** icon and use functions (string, math, logic), usually wrapped around dynamic output.

`triggerBody()?['title']` extracts the `title` key from the trigger's JSON body.

`length(triggerBody()?['title'])` returns that title's length.
{% endhint %}

### Identities and API connections

Both app types can hold a system-assigned or user-assigned managed identity under **Identity** in the resource menu, for authenticating to Microsoft Entra-integrated resources.

An API connection is a resource tied to the app that holds the authentication data a connector uses. Its contents vary:

| Stored in the connection    | Example                             |
| --------------------------- | ----------------------------------- |
| Nothing (no authentication) | HTTP connector calling a public API |
| Managed identity to assume  | Identity-based connector            |
| Sensitive connection string | Storage Account connector           |

Review connections under **API Connections** in the Logic App.

***
