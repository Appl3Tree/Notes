# Microsoft Azure Basics: Virtual Machines

## Virtual machines in Azure

[Azure Virtual Machines](https://learn.microsoft.com/en-us/azure/virtual-machines/overview) host servers in the cloud, from small development databases to enterprise web servers. Azure manages the underlying infrastructure. A VM attaches to a virtual network (VNet) through network interface cards (NICs); each NIC sits in exactly one subnet.

| Network rule       | Detail                                                 |
| ------------------ | ------------------------------------------------------ |
| Minimum NICs       | At least one, with a private IP for intra-VNet traffic |
| Multiple NICs      | Allowed, across multiple subnets                       |
| Public routability | Associate a public IP with a NIC                       |

```
Virtual network
├── Subnet A ── NIC 1 (private IP + public IP) ──┐
├── Subnet B ── NIC 2 (private IP)               ├── VM
└── Subnet C ── NIC 3 (private IP)               ┘
```

### Types and sizes

The [type](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes) sets the resource profile; the size sets the number of virtual CPUs and gigabytes of RAM within that type. Newer generations are generally cheaper and larger sizes cost more.

| Type                                                                                           | Profile                                        | Typical Use                               |
| ---------------------------------------------------------------------------------------------- | ---------------------------------------------- | ----------------------------------------- |
| [General purpose](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes-general)      | Balanced CPU and memory; small sizes available | General servers, development, testing     |
| [Compute optimized](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes-compute)    | High CPU-to-memory ratio                       | Web and app servers, batch processing     |
| [Memory optimized](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes-memory)      | High memory-to-CPU ratio                       | Relational databases, in-memory analytics |
| [Storage optimized](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes-storage)    | High disk throughput                           | Large-scale data processing               |
| [High performance compute](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes-hpc) | Very high CPU and network throughput           | Largest compute workloads                 |

### Storage disks

| Disk                                                                                                                | Purpose                                             | Persistence                                  |
| ------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | -------------------------------------------- |
| [Operating system disk](https://learn.microsoft.com/en-gb/azure/virtual-machines/managed-disks-overview#disk-roles) | Boot drive and OS; required on every VM             | Persistent                                   |
| Temporary disk                                                                                                      | Short-term storage; size depends on type and size   | Usually lost on deallocation                 |
| Data disk                                                                                                           | Application data; managed and redundantly backed up | Survives deallocation and maintenance events |

Store anything non-temporary on a data disk.

### Virtual machine states

Between creation and irreversible deletion (all configuration wiped), a VM is in one of three [main states](https://learn.microsoft.com/en-gb/azure/virtual-machines/states-billing).

| State               | Resources on host     | Compute billing             | Reversible                  |
| ------------------- | --------------------- | --------------------------- | --------------------------- |
| Running             | Allocated             | Billed                      | n/a                         |
| Stopped (allocated) | Still allocated       | Billed                      | Yes                         |
| Deallocated         | Released; powered off | Not billed (storage may be) | Yes, configuration retained |

```
creating -> starting -> running -+-> stopping ---> stopped ------+-> deleted
                ^                |                    |          |
                |                +-> deallocating -> deallocated +
                +--------------------(from stopped or deallocated)
```

| Action                                      | Resulting State                                |
| ------------------------------------------- | ---------------------------------------------- |
| **Stop** in the portal command bar          | Deallocated (shown as "Stopped (Deallocated)") |
| Shutdown or reboot from inside the guest OS | Stopped (allocated), still billed              |

{% hint style="warning" %}
Shutting the OS down from inside the VM leaves it allocated and billed. Use **Stop** in the portal to deallocate.
{% endhint %}

### Redundancy and availability

VMs are ephemeral, so critical and production workloads need redundancy built in.

{% hint style="info" %}
[Availability zones](https://learn.microsoft.com/en-us/azure/reliability/availability-zones-overview) (AZs) are physically separate datacenters within a region, each with independent power, cooling, and networking. Deploying across multiple AZs protects against datacenter-level failure.
{% endhint %}

| Mechanism                                                                                                    | Scope            | Behavior                                                                                       |
| ------------------------------------------------------------------------------------------------------------ | ---------------- | ---------------------------------------------------------------------------------------------- |
| Availability zones                                                                                           | Datacenter level | Resources spread across zones; survives loss of one zone                                       |
| [Availability sets](https://learn.microsoft.com/en-us/azure/virtual-machines/availability-set-overview)      | VM level         | VMs spread across fault domains and update domains                                             |
| [Virtual machine scale sets](https://azure.microsoft.com/en-gb/products/virtual-machine-scale-sets/) (VMSSs) | Fleet level      | Auto-scale VM count with demand, load balance traffic, distribute across AZs and fault domains |

| Domain        | Definition                                             | Effect                                           |
| ------------- | ------------------------------------------------------ | ------------------------------------------------ |
| Fault domain  | Group of VMs sharing a power source and network switch | A hardware failure affects only a subset of VMs  |
| Update domain | Group of VMs that can be updated or rebooted together  | Planned maintenance affects only a subset of VMs |

## Managing virtual machine resources

### Creating virtual machines

| Creation Tab | Key Settings                                                                                                                                                       |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Basics       | Subscription, resource group, name, region, type and size, image, administrator account and authentication (password or SSH key pair), publicly open inbound ports |
| Disks        | OS disk size and type (solid state or hard disk drive); optional data disks (recommended for most production use)                                                  |
| Networking   | VNet and subnet, public IPs, NIC-level network security groups, optional load balancer                                                                             |

The image defines the OS, applications, and configuration. Sources are standard Azure offerings (Linux distributions, Windows Server) or custom images via [Azure Compute Gallery](https://learn.microsoft.com/en-us/azure/virtual-machines/azure-compute-gallery).

{% hint style="warning" %}
By default all ports are open to traffic from within the VM's subnet. Opening inbound ports publicly enables remote access but carries security risk.
{% endhint %}

Many attributes can be changed after creation, for example resizing from the **Size** blade in the VM resource menu.

### Connecting to VMs

| Method                                                                            | OS      | Port         | Authentication              | Notes                                                                                                 |
| --------------------------------------------------------------------------------- | ------- | ------------ | --------------------------- | ----------------------------------------------------------------------------------------------------- |
| SSH                                                                               | Linux   | 22           | SSH key pair                | VM must run an SSH server (standard on Ubuntu); Azure prompts to download the private key at creation |
| Remote Desktop Protocol (RDP)                                                     | Windows | 3389         | Username and password       | Graphical access                                                                                      |
| [Azure Bastion](https://learn.microsoft.com/en-gb/azure/bastion/bastion-overview) | Either  | None exposed | Password or SSH private key | No public IP needed; NSGs only need to allow in-VNet traffic                                          |

Bastion needs extra resources (a bastion host and subnet) but is considered among the most secure options, because traffic cannot reach the VM from outside the VNet. Use it in high-security environments.

```bash
user01@workstation01:~$ ssh -i acmecorp-key.pem azureadmin01@203.0.113.25
```

The `-i` flag supplies the private key file. The **Connect** blade in the VM resource menu shows the exact instructions.

### Virtual machine identities

A VM needs an identity with sufficient permissions to reach other Azure resources. Identities authenticate through Microsoft Entra ID, so no credentials are hardcoded in the VM. Manage them under **Settings**, **Identity** in the VM resource menu.

| Managed identity type | Lifecycle                                               | Sharing                    | Best For                                   |
| --------------------- | ------------------------------------------------------- | -------------------------- | ------------------------------------------ |
| System-assigned       | Created by Azure, tied to one resource, deleted with it | Single resource            | One VM with its own permissions            |
| User-assigned         | Standalone resource                                     | Shareable across resources | Multiple VMs needing identical permissions |

After creating a managed identity (MI), assign it permissions like any other identity. Applications on the VM then request tokens from the instance metadata service, reachable only from inside the instance. Most Azure SDKs handle this automatically. See [managed identities in VMs](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-managed-identities-work-vm).

```
http://169.254.169.254/metadata/identity/oauth2/token
```

***
