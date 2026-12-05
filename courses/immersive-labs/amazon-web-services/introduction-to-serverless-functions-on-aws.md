# AWS Lambda: Introduction to Serverless Functions on AWS

## What is serverless?

A serverless function runs customer code on a cloud service provider (CSP) without the customer provisioning servers. The CSP manages a container fleet that scales with demand, loads the code, and runs it when triggered. The customer sets memory and storage specifications; compute is allocated dynamically. This model is called Function as a Service (FaaS).

## Lambda on AWS

[AWS Lambda](https://docs.aws.amazon.com/lambda/latest/dg/welcome.html) is the Amazon Web Services (AWS) native serverless function service. Supply code plus basic configuration and AWS handles the rest.

| Setting        | Effect                                                                                                       |
| -------------- | ------------------------------------------------------------------------------------------------------------ |
| Memory         | Set by the user; indirectly determines Central Processing Unit (CPU) allocation                              |
| Runtime        | Defines the execution environment and handles communication between the function and Lambda infrastructure   |
| Execution role | Identity and Access Management (IAM) role whose attached policies grant the function access to AWS resources |
| Timeout        | Maximum runtime is 15 minutes; can be configured lower                                                       |
| Billing        | Charged for function duration                                                                                |

| Runtime Type    | Options                                                                                         |
| --------------- | ----------------------------------------------------------------------------------------------- |
| Native runtimes | Node.js, Python, Java, .NET, Go, Ruby                                                           |
| Other languages | Implement a [custom runtime](https://docs.aws.amazon.com/lambda/latest/dg/runtimes-custom.html) |

## Invoking a Lambda function

Lambda functions can be invoked through several triggers, and each invocation can pass an event (a JSON object of key-value pairs) that the function code exposes as variables. When the invoker is a person or script, the event structure and content are freely defined.

| Invocation Method                                                                 | Notes                                                                                        |
| --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Console, Command Line Interface (CLI), or Application Programming Interface (API) | Same as other AWS services                                                                   |
| Function Uniform Resource Locator (URL) endpoint                                  | Configurable per function                                                                    |
| Other AWS services                                                                | Example: Simple Storage Service (S3) triggers a function when an object is added to a bucket |
| Schedule                                                                          | Amazon EventBridge Scheduler                                                                 |

| Invocation Type | Behavior                                               | Output Handling                                                                                                                                             |
| --------------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Synchronous     | Function runs immediately                              | Output returned to the invoker as the response                                                                                                              |
| Asynchronous    | Event payload is queued and Lambda processes the queue | Output not returned to the invoker; can be forwarded to a destination such as Simple Notification Service (SNS), Simple Queue Service (SQS), or EventBridge |

AWS services often invoke Lambda asynchronously.

```
Synchronous                          Asynchronous

Invoker ──event──► Lambda            Invoker ──event──► Queue ──► Lambda
Invoker ◄─output── Lambda                                           │
                                                                    ▼
                                                   Destination (SNS / SQS / EventBridge)
```

## Permissions

Lambda involves two separate permission sets: permissions on identities that manage or invoke the function, and permissions the function itself holds through its execution role.

| Permission Type       | Applies To                                                            | Mechanism                                                     | Notes                                                                                                                                          |
| --------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Identity permissions  | Users and roles that maintain, create, modify, or invoke the function | IAM policies attached to the identity                         | Read and list show resources and configuration; write modifies, creates, or deletes resources. **Invoke is classified as a write permission.** |
| Resource-based policy | Function itself                                                       | Policy on the function                                        | Lets external AWS accounts and anonymous principals invoke it; enables service-driven automation such as S3 event triggers                     |
| Execution role        | Function code at runtime                                              | IAM role assumed automatically by Lambda via its trust policy | Any AWS action the code performs must be allowed in the role's attached policy                                                                 |

{% hint style="warning" %}
A resource-based policy can grant invoke rights to anonymous principals. Review these policies when auditing exposed functions.
{% endhint %}

Trust policy that allows Lambda to assume an execution role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "lambda.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

## Logging and monitoring

Lambda sends logs to Amazon CloudWatch automatically, provided the execution role can write logs. The AWS-managed policy `AWSLambdaBasicExecutionRole` grants this.

| Artifact Type         | Value                                     | Source                          | Significance                              |
| --------------------- | ----------------------------------------- | ------------------------------- | ----------------------------------------- |
| Log group             | One per function                          | CloudWatch                      | Groups all logs for a function            |
| Log stream            | One per invocation                        | CloudWatch                      | Separates logs by invocation              |
| Start and end entries | Contain a unique request id               | Lambda                          | Correlates entries to a single invocation |
| Report entry          | Duration, billed duration, memory used    | Lambda, after the function ends | Performance and cost review               |
| Metrics               | Invocation count, success count, run time | CloudWatch                      | Function health and usage                 |

## Cold starts

On invocation, AWS provisions a container and mounts the code, runtime, and environment variables. The container persists while the function is active and for a short time after code finishes.

| State      | Condition                                                                  | Effect                                            |
| ---------- | -------------------------------------------------------------------------- | ------------------------------------------------- |
| Warm       | Steady stream of events keeps the container alive                          | Invocation to code start takes milliseconds       |
| Cold start | Container expired after inactivity; next event provisions one from scratch | Invocation to code start can take several seconds |

## Layers

Layers are additional packaged code a function depends on, such as dependencies, datasets, or configuration files. Multiple functions can share a layer and differ only in their main code. Lambda places layers in `/opt` on the function's container.

## Networking

| Configuration                                       | Internet Access                          | Private Resource Access | Notes                                                                                              |
| --------------------------------------------------- | ---------------------------------------- | ----------------------- | -------------------------------------------------------------------------------------------------- |
| Default (Lambda-managed Virtual Private Cloud, VPC) | Yes, plus public AWS services            | No                      | This VPC is fully separate from any VPC in the account                                             |
| Attached to account VPC                             | Only if the VPC provides internet access | Yes, both directions    | Creates an elastic network interface that resources in the VPC's subnets use to reach the function |

```
Users ──code + layers──► Lambda service ──provisions──► Container
                                                       (Lambda-managed VPC)
                                                              │
                          optional attach (elastic network interface)
                                                              ▼
                                                    Account VPC subnets
```

#### Field Notes

| Item                   | Value                                             |
| ---------------------- | ------------------------------------------------- |
| Trust policy principal | `lambda.amazonaws.com`                            |
| Trust policy action    | `sts:AssumeRole`                                  |
| Managed logging policy | `AWSLambdaBasicExecutionRole`                     |
| Layer mount path       | `/opt`                                            |
| Maximum timeout        | 15 minutes                                        |
| Event format           | JSON key-value pairs                              |
| Log structure          | Log group per function, log stream per invocation |

***
