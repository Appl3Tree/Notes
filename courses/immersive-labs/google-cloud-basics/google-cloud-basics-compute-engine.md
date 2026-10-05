# Google Cloud Basics: Compute Engine

## Summary

[Google Cloud](https://cloud.google.com/) [Compute Engine](https://cloud.google.com/products/compute) provides managed virtual machines (VMs) with configurable compute, storage, networking, identity, availability, and security controls.

## Prerequisites

| Capability                                                                         | Required Condition                                                                                               | Why It Matters                                                            |
| ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Google Cloud fundamentals                                                          | Understand projects, resources, and basic cloud concepts                                                         | Compute Engine resources exist within the Google Cloud resource hierarchy |
| Virtual networking                                                                 | Understand [Virtual Private Cloud (VPC)](https://cloud.google.com/vpc/docs/overview), subnets, and IP addressing | VM connectivity depends on VPC network configuration                      |
| Google Cloud console                                                               | Be able to navigate and configure resources                                                                      | VM creation exposes most configuration through console panes              |
| [Identity and Access Management (IAM)](https://cloud.google.com/iam/docs/overview) | Understand roles and service identities                                                                          | VM permissions rely on service accounts, IAM roles, and access scopes     |

## Virtual machines in Compute Engine

A Compute Engine VM behaves like a virtualized server while Google manages the underlying physical infrastructure.

| Component    | Purpose                                                    |
| ------------ | ---------------------------------------------------------- |
| vCPU         | Virtual central processing units allocated to the instance |
| Memory       | Random access memory (RAM) allocated to the VM             |
| OS image     | Template used to create the boot disk                      |
| Storage      | Block storage used for boot and application data           |
| vNIC         | Virtual network interface connecting the VM to a VPC       |
| Network tags | Identifiers that VPC firewall rules can target             |

OS images fall into two main categories:

| Image Type      | Description                                                           | Typical Use                                           |
| --------------- | --------------------------------------------------------------------- | ----------------------------------------------------- |
| Public OS image | Maintained by Google, open-source communities, or third-party vendors | Standard Linux or Windows deployments                 |
| Custom OS image | Created from an existing environment or boot disk                     | Replicating configured systems or migrating workloads |

Network tags are assigned to VM instances and can be referenced by VPC firewall rules to control traffic to matching instances.

## Networking

Each VM virtual network interface card (vNIC) connects to a specific subnet in a VPC network.

* Each vNIC receives an internal private IP address for VPC communication.
* A VM can optionally receive an external public IP address for internet connectivity.
* External addresses may be temporary or permanent.
* Multiple vNICs can connect a VM to different subnets within the VPC.

## Machine families

Compute Engine organizes VM hardware as **machine family → machine series → machine type**. Machine families select the broad workload profile, while series and types determine hardware generation and concrete resource allocations.

| Machine Family        | Best For                                        | Characteristics                                                        |
| --------------------- | ----------------------------------------------- | ---------------------------------------------------------------------- |
| General purpose       | Mixed workloads                                 | Balanced CPU and memory                                                |
| Compute-optimized     | CPU-intensive applications                      | High CPU performance per VM                                            |
| Memory-optimized      | Databases and in-memory analytics               | Large memory allocations                                               |
| Storage-optimized     | Storage-intensive workloads                     | High-performance local storage                                         |
| Accelerator-optimized | Machine learning and high-performance computing | GPUs or [Tensor Processing Units (TPUs)](https://cloud.google.com/tpu) |

### Machine series

A machine series represents a hardware generation or a more specific optimization within a machine family.

| Series   | Purpose                    |
| -------- | -------------------------- |
| N series | General-purpose workloads  |
| M series | Memory-intensive workloads |

Generation numbers distinguish hardware generations. For example, `N2` represents a newer generation than `N1` and may provide newer CPU platforms, capabilities, or performance.

### Machine types

A machine type defines a specific vCPU and memory configuration within a machine series.

Machine-type names can also communicate the memory-to-vCPU ratio:

| Type Component | Approximate Memory Ratio | Purpose                         |
| -------------- | -----------------------: | ------------------------------- |
| `standard`     |          \~4 GB per vCPU | Balanced workloads              |
| `hypermem`     |         \~21 GB per vCPU | Very memory-intensive workloads |

#### Local SSD machine types

The `-lssd` suffix indicates that Local SSD storage is automatically attached.

Example:

`c3d-standard-60-lssd`

These machine types suit workloads requiring fast temporary local storage, such as caches or high-performance databases.

#### Bare metal machine types

The `-metal` suffix identifies bare-metal machine types.

Bare-metal instances:

* Do not use a virtualization hypervisor layer.
* Provide direct access to the physical hardware.
* Suit specialized or high-performance workloads where virtualization overhead is undesirable.

#### Custom machine types

Custom machine types allow explicit selection of vCPU and memory rather than using a predefined configuration.

* Supported for the **N** and **E** series within the general-purpose family.
* Useful when predefined resource ratios do not fit the workload.
* Typically cost approximately 5% more than an equivalent predefined configuration.

### Understanding machine type names

Machine-type strings encode several resource characteristics.

`c3d-standard-60-lssd`

| Component  | Meaning                                                                  |
| ---------- | ------------------------------------------------------------------------ |
| `c`        | Compute-optimized family                                                 |
| `3`        | Third-generation series                                                  |
| `d`        | Series variant providing specific performance or feature characteristics |
| `standard` | Standard memory ratio, approximately 4 GB per vCPU                       |
| `60`       | 60 vCPUs                                                                 |
| `lssd`     | Local SSD automatically attached                                         |

## Storage disks

Compute Engine uses block storage for VM boot and data volumes. The main options differ in persistence, performance, latency, and lifecycle behavior.

| Storage Type    | Attachment               | Persistence | Key Characteristic                                       | Best For                                        |
| --------------- | ------------------------ | ----------- | -------------------------------------------------------- | ----------------------------------------------- |
| Persistent Disk | Network attached         | Durable     | Snapshots and VM-independent persistence                 | General persistent storage                      |
| Hyperdisk       | Network attached         | Durable     | Higher performance ceilings and configurable performance | Demanding persistent workloads                  |
| Local SSD       | Physically local to host | Ephemeral   | Very high IOPS and low latency                           | Cache, scratch space, temporary high-speed data |

### Persistent Disk

Persistent Disk (PD) provides durable, network-attached block storage.

Key properties:

* Data persists independently of the VM lifecycle.
* Volumes function similarly to virtual hard drives.
* Snapshots support backup, restoration, and cloning.
* Multiple PD types provide different cost and performance characteristics.

{% hint style="info" %}
Google recommends using Persistent Disk when Hyperdisk is unavailable for the required workload or configuration.
{% endhint %}

### Hyperdisk

Hyperdisk provides higher maximum performance limits than Persistent Disk.

Available variants include:

* Balanced
* Throughput
* Extreme

For performance-oriented variants, Input/Output Operations Per Second (IOPS) and throughput can be provisioned independently from disk capacity. This separates storage size from performance requirements.

### Local SSDs

Local SSDs are physically attached to the host running the VM.

* Very high IOPS.
* Low latency.
* Data is lost when the VM is stopped.
* Appropriate only for temporary or reproducible data.

Common uses include caching and scratch storage.

## Virtual machine identities

Compute Engine VMs use **service accounts** as workload identities when accessing Google Cloud APIs and services.

A VM assumes its attached service account identity and obtains short-lived access tokens from the internal metadata server. Google Cloud SDKs and client libraries can automatically refresh these tokens, avoiding hardcoded long-lived credentials.

#### Service account hardening

| Configuration                          | Recommended State                         | Security Effect                                         |
| -------------------------------------- | ----------------------------------------- | ------------------------------------------------------- |
| Workload identity                      | Dedicated service account per workload    | Reduces permission sharing between unrelated workloads  |
| IAM roles                              | Only permissions required by the workload | Enforces least privilege                                |
| Default Compute Engine service account | Avoid where practical                     | Reduces overprivileged shared identities                |
| Unnecessary default-account roles      | Remove                                    | Reduces blast radius                                    |
| Automatic IAM grants                   | Disable                                   | Prevents broad permissions being automatically assigned |

Organization policy constraint:

`iam.automaticIamGrantsForDefaultServiceAccounts`

This prevents automatic broad IAM grants to default service accounts.

Operational behavior:

* A VM can use only **one service account at a time**.
* The same service account can be reused across multiple functionally similar VMs.
* A service account can be changed after VM creation.
* The VM must be **stopped** before changing the attached service account.

### Access scopes

Access scopes and IAM roles form separate authorization layers.

| Control       | Function                                                                       |
| ------------- | ------------------------------------------------------------------------------ |
| Access scopes | Restrict which broad Google Cloud API categories the VM can request tokens for |
| IAM roles     | Define what operations the service account is permitted to perform             |

Effective access is therefore constrained by both mechanisms.

Access scopes:

* Are set when the VM is created.
* Can be modified while the VM is stopped.
* Apply throughout the VM's lifetime.
* Can restrict API access even if the attached service account has broader IAM permissions.

Restrictive scopes reduce the impact of IAM mistakes, unintended access, and potential lateral movement.

## Managing virtual machine resources

Compute Engine VM creation requires decisions across compute, storage, data protection, networking, observability, identity, and security.

### Machine configuration

Configure the fundamental compute placement and capacity:

* Instance name
* Provisioning location
* Machine family and series
* Machine type
* vCPU and memory allocation

### OS and disk storage

Configure the operating system and storage layout:

* Select the OS image.
* Configure the boot disk type and size.
* Attach additional data disks where required.
* Select an appropriate storage tier for performance and durability requirements.

Google encrypts Compute Engine disks at rest by default using Google-managed encryption keys.

### Data protection

Design backup and disaster-recovery controls based on workload recovery requirements.

Common mechanisms include:

* Disk snapshots
* Snapshot schedules
* Regional replication
* Recovery copies independent of the running VM

Backups should protect against both instance failure and accidental or malicious data loss.

### Networking

Select the VM's VPC network, subnet, network interfaces, and IP configuration.

Network tags can associate VM instances with applicable VPC firewall rules.

Example tag:

`https-server`

This can be used by a firewall rule that permits HTTPS traffic over TCP port `443`.

### Observability

The [Ops Agent](https://cloud.google.com/stackdriver/docs/solutions/agents/ops-agent/) collects telemetry from Windows and Linux VMs.

| Telemetry | Destination                                             |
| --------- | ------------------------------------------------------- |
| Metrics   | [Cloud Monitoring](https://cloud.google.com/monitoring) |
| Logs      | [Cloud Logging](https://cloud.google.com/logging)       |

Application-specific logs or custom telemetry sources may require additional Ops Agent configuration.

### Security

Security configuration includes:

* Service account selection
* Access scopes
* Shielded VM settings
* Confidential computing
* OS Login
* Two-step verification
* SSH key handling
* Blocking project-wide SSH keys where appropriate

Identity-based access should be preferred over unmanaged long-lived SSH credentials.

### Advanced options

Additional controls include:

| Configuration            | Purpose                                                   |
| ------------------------ | --------------------------------------------------------- |
| Delete protection        | Prevents accidental VM deletion until explicitly disabled |
| Labels                   | Organizes resources using metadata                        |
| Tags                     | Associates resources with policy or networking behavior   |
| Description              | Adds administrative context                               |
| Reservations             | Pre-allocates VM capacity in a specific zone              |
| Encryption configuration | Selects Google-managed or customer-managed keys           |
| Custom metadata          | Supplies application or instance configuration            |
| Startup script           | Automates initialization when the VM boots                |

**Reservations** pre-allocate resources such as vCPUs and memory, improving the likelihood that required capacity will be available when an instance starts.

**Customer-managed encryption keys (CMEK)** provide customer control over the keys used to protect data at rest.

Startup scripts can automate tasks such as:

* Installing packages.
* Applying configuration.
* Starting services.
* Initializing applications.

## Changing virtual machine states

Compute Engine instances transition through several lifecycle states.

| State        | Meaning                                                   | Resource/Billing Behavior                              |
| ------------ | --------------------------------------------------------- | ------------------------------------------------------ |
| Provisioning | Resources are being allocated and the VM is being created | VM is not yet usable                                   |
| Staging      | Compute Engine is preparing the VM to start               | Startup resources are being prepared                   |
| Running      | VM is active and usable                                   | CPU, memory, and disk are billed                       |
| Stopped      | VM is shut down but retained                              | CPU and memory billing stops; storage remains billable |
| Suspended    | Memory state is written to disk for faster resume         | Saved state consumes storage                           |
| Terminated   | VM stopped unexpectedly or was forcefully shut down       | Instance can generally be restarted                    |
| Deleted      | VM and non-retained resources are permanently removed     | Instance cannot be restarted                           |

Common lifecycle actions include:

* **Start/Resume**
* **Stop**
* **Suspend**
* **Reset**
* **Delete**

## Connecting to VMs

Secure VM administration should avoid exposing management services directly to the internet where possible. Google Cloud provides identity-aware connection methods that work without assigning a public IP address.

### Secure access without public IPs

| Control                                                                      | Purpose                                                  | Security Benefit                               |
| ---------------------------------------------------------------------------- | -------------------------------------------------------- | ---------------------------------------------- |
| [Identity-Aware Proxy (IAP)](https://cloud.google.com/security/products/iap) | Tunnels management traffic through Google infrastructure | Enables IAM-controlled SSH without a public IP |
| [OS Login](https://cloud.google.com/compute/docs/oslogin)                    | Maps IAM identities and roles to Linux login access      | Centralizes SSH authorization and auditing     |

#### Identity-Aware Proxy

IAP provides an identity-aware tunnel to a VM.

* Public VM IP address is not required.
* Access decisions are based on IAM permissions.
* Administrative connection activity can be audited.
* Useful for reducing direct network exposure of SSH services.

#### OS Login

OS Login replaces individually managed SSH access with IAM-controlled Linux login authorization.

When enabled:

* Linux access is tied to IAM identities and roles.
* SSH account management becomes centralized.
* Existing `authorized_keys`-based access is removed from the VM.
* Access changes can be controlled through IAM rather than editing keys on individual systems.

### Connection methods

| Method               | Public IP Required                                    | Typical Use                           |
| -------------------- | ----------------------------------------------------- | ------------------------------------- |
| SSH-in-browser       | No, when IAP is used                                  | Short-term interactive administration |
| `gcloud compute ssh` | No, when tunneled through IAP                         | CLI-based administration              |
| Standard SSH client  | Normally yes unless another tunnel or bastion is used | Traditional SSH workflows             |

The [Google Cloud CLI](https://cloud.google.com/sdk/gcloud) supports SSH connections to Compute Engine instances:

```bash
$ gcloud compute ssh workstation01
Linux workstation01 6.x GNU/Linux
user01@workstation01:~$
```

`gcloud compute ssh` can connect through either public or private connectivity depending on the environment and can use IAP for instances without public IP addresses.

### Best practice

Combine **OS Login** with **IAP tunneling** for scalable administrative access.

This design:

* Eliminates the requirement for public VM IP addresses.
* Centralizes authorization through IAM.
* Avoids distributing unmanaged SSH keys across instances.
* Improves administrative auditing and compliance visibility.

## Secure VM types

Google Cloud provides Shielded VMs and Confidential VMs for workloads requiring stronger hardware-backed security controls.

| Feature            | Shielded VM                                                               | Confidential VM                                                   |
| ------------------ | ------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| Primary goal       | Protect boot integrity                                                    | Protect data while it is being processed                          |
| Threat focus       | Rootkits, bootkits, boot tampering                                        | Exposure of data in memory                                        |
| Key technologies   | Secure Boot, virtual Trusted Platform Module (vTPM), integrity monitoring | Memory encryption using supported confidential-computing hardware |
| Performance impact | Minimal for most workloads                                                | May introduce minor overhead                                      |
| Typical deployment | Recommended general VM hardening                                          | Sensitive or regulated workloads                                  |

#### Shielded VM

Shielded VM features verify and protect the system boot process.

Core controls:

* Secure Boot
* Virtual Trusted Platform Module (vTPM)
* Integrity monitoring

Shielded VM protections can be required across an organization with:

`constraints/compute.requireShieldedVm`

This organization policy ensures newly created VM instances use Shielded VM capabilities.

#### Confidential VM

Confidential VMs protect data while it is actively being processed in memory.

They are suited to workloads handling highly sensitive information, including regulated datasets.

Key characteristics:

* Memory encryption.
* Hardware-backed confidential computing.
* Requires compatible hardware such as AMD SEV-capable machines.
* May introduce limited performance overhead.
* Adds confidentiality protections beyond standard disk encryption.

***
