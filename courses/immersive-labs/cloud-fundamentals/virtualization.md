# Virtualization

## What are virtual machines?

Virtual machines (VMs) let a single host run multiple operating systems (OSs) simultaneously, each isolated from the host and from other VMs by default, though shared directories can be configured explicitly. A VM is more resource-intensive than a container, which shares a single host OS across multiple applications (see the Container Hardening: Introduction to Containerization lab for more detail). Each VM is allocated its own virtual hard drives, network adapters, and hardware adapters, and VMs are commonly used to consolidate multiple physical servers onto fewer machines.

## Hypervisors

Hypervisors, also called Virtual Machine Monitors (VMMs), abstract the operating system and software from the underlying host hardware and manage creation and execution of VM guests.

| Type                | Runs On                               | Typical Use                            | Examples                                                                                                              |
| ------------------- | ------------------------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Type 1 (bare-metal) | Directly on host hardware             | Commercial data center deployments     | [Xen](https://xenproject.org/), Hyper-V, ESXi, Red Hat Enterprise Virtualization                                      |
| Type 2 (hosted)     | As a program on top of an existing OS | End-user desktop/laptop virtualization | [VMware Workstation](https://www.vmware.com/products/workstation-pro.html), [VirtualBox](https://www.virtualbox.org/) |

## Pros of VMs

* Snapshots capture VM state for rapid restoration after a fatal error, which makes VMs useful for malware analysis.
* Multiple OSs run on shared hardware, reducing physical device count and centralizing asset management.
* Sandboxing isolates processes and virtual hard disks, so malware damage to a VM's virtual disk does not affect the host.
* Disaster recovery is fast since destroyed VMs can be redeployed quickly to limit downtime.
* Scalability is cost-effective: new VMs can be created or destroyed without provisioning or disposing of physical hardware.
* Legacy OSs can run inside a VM while the host device stays updated, providing forward compatibility.

## Cons of VMs

* Performance depends on host resources; the host must be powerful enough to support multiple or resource-intensive VMs without degradation.
* Efficiency is reduced because VMs access hardware indirectly through the host.
* Setup complexity is higher, often requiring virtual local area networks for connectivity and hardware keys to bind physical ports.
* Host machine reliance means a host outage (attack or otherwise) takes down every VM it hosts simultaneously.
* Shared infrastructure risk: a hypervisor flaw can let one VM access the host or other VMs, compromising multiple VMs from a single vulnerability.

***
