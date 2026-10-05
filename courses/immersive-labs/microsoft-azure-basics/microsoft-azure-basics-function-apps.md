# Microsoft Azure Basics: Function Apps

## Serverless functions in Azure

[Azure Functions](https://learn.microsoft.com/en-us/azure/azure-functions/functions-overview?pivots=programming-language-python) is Microsoft Azure's serverless compute service. Azure manages networking, infrastructure, and automatic scaling, and billing covers compute only while code runs. Languages include C#, Java, JavaScript, PowerShell, and Python.

Code executes in response to a trigger. Bindings connect the function to other Azure resources. When triggered, Azure allocates compute, runs the code (reading any bound inputs), sends results to any bound outputs, then scales compute back down.

```
Trigger (HTTP request, blob upload, Event Grid event, timer)
        |
        v
  Function executes
   ^            |
   |            v
Input bindings   Output bindings
(storage account, (storage queue, notification,
 Azure SQL DB)     Cosmos DB, HTTP response)
```

Functions integrate with [Azure Automation](https://learn.microsoft.com/en-us/azure/automation/overview), [Azure Logic Apps](https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-overview), [Azure Event Grid](https://learn.microsoft.com/en-us/azure/event-grid/overview), and [Azure Service Bus](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-messaging-overview) for larger workflows.

## The components of a function

### Function apps

A [function app](https://learn.microsoft.com/en-us/azure/azure-functions/functions-reference?tabs=blob#function-app) (FA) is the execution context for a group of functions. It sets attributes shared by all of them.

| Attribute             | Effect                                                 |
| --------------------- | ------------------------------------------------------ |
| Pricing plan          | Scaling behavior and function timeouts                 |
| Operating system (OS) | Platform of the compute resources                      |
| Runtime               | Language, software, and libraries (Python, .NET, Java) |

Each FA is hosted on [Azure App Service](https://learn.microsoft.com/en-gb/azure/app-service/getting-started?pivots=stack-python), a platform-as-a-service for web services, which handles networking between the FA, the internet, and other Azure resources. To reach resources inside a virtual network, [associate the FA with a private endpoint](https://learn.microsoft.com/en-us/azure/azure-functions/functions-create-vnet).

An FA also stores settings the code needs, as connection strings holding an endpoint and credentials.

| Setting                                 | Purpose                                                                                                                       |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `AzureWebJobsStorage`                   | Connection string for the storage account associated with the FA                                                              |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Lets functions log to [Application Insights](https://learn.microsoft.com/en-us/azure/azure-monitor/app/app-insights-overview) |

```
Server=tcp:sqlsrv01.database.windows.net,1433; User ID=sqluser01; Password=P@ssw0rd-Demo1; Database=appdb01
```

#### Managed identities

An FA can use managed identities like a virtual machine: system-assigned (tied to the app's lifecycle) or user-assigned (shareable across function apps). They authenticate to any resource that supports Microsoft Entra ID, which removes hardcoded credentials and simplifies rotation. They are also useful when no input or output binding exists for a service. See [managed identities in Azure Functions](https://learn.microsoft.com/en-us/azure/azure-functions/functions-identity-based-connections-tutorial).

The same connection string rewritten for managed identity authentication:

```
Server=tcp:sqlsrv01.database.windows.net,1433; Authentication=Active Directory Managed Identity; Database=appdb01
```

### Functions

{% hint style="warning" %}
Implementation of code, config files, and bindings differs by runtime, OS, and programming model. The examples here use Python 3.11 and the [v2 programming model for Python](https://learn.microsoft.com/en-gb/azure/azure-functions/functions-reference-python?tabs=asgi%2Capplication-level\&pivots=python-mode-decorators), which declares bindings with decorators. See [supported languages](https://learn.microsoft.com/en-gb/azure/azure-functions/supported-languages?tabs=isolated-process%2Cv4\&pivots=programming-language-csharp).
{% endhint %}

A function always has a code file and sometimes configuration files. Configuration usually defines the entry-point script, whether the function is enabled, the trigger, and the bindings.

```json
{
  "disabled": false,
  "bindings": [
    {
      "authLevel": "anonymous",
      "type": "httpTrigger",
      "direction": "in",
      "name": "requestBinding",
      "methods": [
        "get",
        "post"
      ]
    },
    {
      "name": "outputBlob",
      "direction": "out",
      "type": "blob",
      "path": "uploads",
      "connection": "AzureWebJobsStorage"
    }
  ]
}
```

This function is enabled, has one HTTP trigger (GET or POST), and one blob output binding that writes to the `uploads` container in the storage account from the `AzureWebJobsStorage` connection string. The `name` of each binding in `function.json` is the parameter name used in code.

```python
import azure.functions as func
def main(requestBinding: func.HttpRequest, outputBlob: func.Out[str]):
    username = requestBinding.params.get('username')
    blob_content = f"This blob belongs to {username}"
    outputBlob.set(blob_content)
    return('OK')
```

The code reads the `username` parameter from the HTTP request and writes a blob containing it.

#### Bindings

| Binding type | Role                                       | Examples                                                                  |
| ------------ | ------------------------------------------ | ------------------------------------------------------------------------- |
| Trigger      | Starts execution; exactly one per function | Timer, HTTP request, storage account, Azure Cosmos or Azure SQL database  |
| Input        | Data the function reads once triggered     | Retrieve a blob to resize                                                 |
| Output       | Destination for function results           | Resized blob to a container, HTTP response, queue message, database entry |

See the [full list of supported bindings](https://learn.microsoft.com/en-us/azure/azure-functions/functions-triggers-bindings?tabs=isolated-process%2Cpython-v2\&pivots=programming-language-csharp#supported-bindings).

## Managing serverless functions

### Creating function apps

Create the function app first: **Function Apps** service, **Create**.

| Setting                   | Detail                                                                                                                  |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Name                      | Must be unique; the app is served at `<function-app-name>.azurewebsites.net`                                            |
| Deployment mode           | Code (plain scripts) or container image (for extra packages and libraries)                                              |
| Runtime stack and version | Language or framework and its version (Python, Node.js, .NET)                                                           |
| OS                        | Some languages support only specific operating systems                                                                  |
| Hosting plan              | Scaling, network isolation, timeouts, concurrency, pricing; the consumption plan (pay-as-you-go) suits entry-level apps |

Further options: a storage account for FA files (sets the default connection string), networking (public or virtual network), Application Insights, and automatic deployment from GitHub.

{% hint style="info" %}
Create FAs in new resource groups. A resource group is mapped to a specific pool of infrastructure when its first FA is created. A new FA with a different plan in the same group can fail if that pool does not support the plan. See [known limitations](https://learn.microsoft.com/en-us/azure/azure-functions/functions-scale#limitations-for-creating-new-function-apps-in-an-existing-resource-group).
{% endhint %}

### Creating functions

Functions are developed in the portal (specific runtimes and plans only) or locally in an IDE such as Visual Studio Code or with [Azure Functions Core Tools](https://learn.microsoft.com/en-us/azure/azure-functions/functions-run-local?tabs=linux%2Cportal%2Cv2%2Cbash\&pivots=programming-language-python). In the portal, use **Create function** on the FA **Overview**. Locally developed functions appear in the portal only after deployment.

Choose a template by trigger type, name the function, and supply the trigger's settings. A blob trigger needs a path (including the container name) and a connection string, which sets the storage account and authentication method. Keyword terms are allowed: in the path `sample-workitems/{name}`, `{name}` resolves to the name of the uploaded blob that fired the trigger.

#### Writing and testing code

| Topic                              | Detail                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Authoring                          | Mainly local, via [IDE extensions](https://learn.microsoft.com/en-gb/azure/azure-functions/functions-develop-vs-code?tabs=node-v4%2Cpython-v2%2Cisolated-process%2Cquick-create\&pivots=programming-language-python) or [CLI tools](https://learn.microsoft.com/en-gb/azure/azure-functions/functions-run-local?tabs=windows%2Cisolated-process%2Cnode-v4%2Cpython-v2%2Chttp-trigger%2Ccontainer-apps\&pivots=programming-language-python); both can test and deploy |
| Portal editing                     | Only for certain languages and [plans](https://learn.microsoft.com/en-us/azure/azure-functions/functions-how-to-use-azure-function-app-settings?tabs=azure-portal%2Cto-premium#development-limitations-in-the-azure-portal)                                                                                                                                                                                                                                          |
| View code and run test invocations | **Code + Test** tab of the function, after deployment                                                                                                                                                                                                                                                                                                                                                                                                                |
| Python v2 model                    | All functions live in one file, for example `function_app.py`                                                                                                                                                                                                                                                                                                                                                                                                        |

#### Deleting functions

In some runtimes, delete from the **Functions** tab of the FA **Overview**. Alternatively, remove all code and redeploy; the function is deleted automatically after a while.

#### Managing integrations

Depending on language, programming model, and plan, bindings are configured in the **Integration** section of the function's resource menu or in the FA deployment package. In the portal, pick the binding type, which determines the remaining parameters. An Azure Queue Storage binding needs the queue name and the message parameter name used in code. Multiple inputs and outputs are allowed.

In the Python v2 model, bindings are declared as decorators above the function:

```python
@app.route(route="HTTPtoQueue", auth_level=func.AuthLevel.ANONYMOUS)
@app.queue_output(arg_name="queueMessage", 
                  queue_name="highPriority", 
                  connection="<CONNECTION_STRING>")
def main(req: func.HttpRequest, queueMessage: func.Out[str]) -> func.HttpResponse:
    queueMessage.set("This is a message")
```

The `queue_output` decorator declares a storage queue output binding named `queueMessage`, which sends a message to the `highPriority` queue in the storage account from the connection string. See [Python binding code examples](https://learn.microsoft.com/en-us/azure/azure-functions/functions-triggers-bindings?tabs=isolated-process%2Cpython-v2\&pivots=programming-language-python#bindings-code-examples).

#### Monitoring functions

With Application Insights enabled, an invocation trace is recorded on every execution. Review successes, failures, and log output under **Invocations** in the resource menu; open an invocation to read its log messages when debugging or hunting anomalous runs.

***
