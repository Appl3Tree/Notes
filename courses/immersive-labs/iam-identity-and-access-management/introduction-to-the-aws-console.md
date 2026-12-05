# Introduction to the AWS Console

## Summary

The AWS management console is a browser-based graphical interface for managing AWS resources such as S3 buckets, Lambda functions, and EC2 instances.

## Accessing the console

The AWS console is available at:

`console.aws.amazon.com/console/home`

AWS provides two web console sign-in options:

| Sign-in type | Privileges                                          | Security consideration                          |
| ------------ | --------------------------------------------------- | ----------------------------------------------- |
| Root user    | Owns the AWS account and has the highest privileges | Protect credentials with strict access controls |
| IAM user     | Lower-privileged identity used for routine tasks    | Grant only the permissions required             |

IAM user authentication requires:

1. The 12-digit AWS account ID or account alias.
2. The IAM username.
3. The IAM password.

## Navigating around

The AWS management console navigation bar provides access to:

* AWS services
* Account management
* Region selection
* AWS support
* AWS documentation

The console search bar can be used to locate and open individual AWS services.

## Your permissions and privileges

For non-root AWS identities, permissions are **deny-all by default**. Access must be explicitly granted through Identity and Access Management (IAM).

This supports the **principle of least privilege**, where users receive only the permissions required for their assigned tasks.

Attempting an unauthorized action results in a permission error.

## Regions

An AWS **region** is a physical geographic location containing clusters of AWS data centers.

Region selection matters because:

* Resources may exist only in a particular region.
* Some AWS services and features are available only in specific regions.
* Changing the selected region can change which resources appear in the console.

The active region can be changed from the region selector in the upper-right area of the console.

Example region identifiers:

* `eu-west-1`
* `us-east-1`

## Popular services

### S3

Simple Storage Service (S3) provides cloud object storage with scalability, availability, security, and high performance.

An S3 **bucket** is a container for storing objects. The source describes an account limit of up to 100 buckets.

Typical console workflow:

1. Search for **S3**.
2. Open the S3 service.
3. Review the available buckets.
4. Select a bucket to inspect its contents and folder structure.

### Lambda

AWS Lambda provides **serverless functions**, allowing code to run without directly managing the underlying servers.

Common uses include:

* File processing
* Data analytics
* Data processing

Lambda functions displayed in the console depend on the currently selected AWS region.

Typical console workflow:

1. Search for **Lambda**.
2. Open **Functions**.
3. Select a deployed function.
4. Use the **Actions** menu to perform available operations.

**Amazon EC2**

Elastic Cloud Compute (EC2) provides virtual machine compute capacity.

EC2 instances can be configured with characteristics including:

* Storage capacity
* Processor capabilities
* Network security controls
* Permissions
* Other compute capabilities

EC2 instances displayed in the console depend on the currently selected AWS region.

Typical console workflow:

1. Search for **EC2**.
2. Open the EC2 service.
3. Review running instances in the selected region.
4. Select an instance.
5. Use **Actions** for available instance operations.
6. Use **Instance State** to change the instance lifecycle state.

***
