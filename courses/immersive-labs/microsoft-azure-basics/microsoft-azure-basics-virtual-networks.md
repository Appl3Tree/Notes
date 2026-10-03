# Microsoft Azure Basics: Virtual Networks

## Virtual networking concepts

A virtual network (VNet) in [Microsoft Azure](https://azure.microsoft.com) is a logically isolated IP address space that separates resources such as virtual machines (VMs) from the wider internet and from other tenants. A VNet is tied to one subscription and scoped to one region, but it can contain resources from multiple resource groups. Multiple VNets can exist per region or subscription.

The primary VNet component is the subnet, a subsection of the VNet address range where networked resources (VMs, load balancers, firewalls) are deployed.

### CIDR sizing

Choose a Classless Inter-Domain Routing (CIDR) range large enough for the workload. The suffix sets the number of addresses, which caps the number of subnets. The portal's suggested default is `10.0.0.0/16`, inside the private Class A range. Read more on [CIDR notation](https://www.digitalocean.com/community/tutorials/understanding-ip-addresses-subnets-and-cidr-notation-for-networking#cidr-notation).

| CIDR          | Addresses |
| ------------- | --------- |
| `10.0.0.0/16` | 65,536    |
| `10.0.0.0/28` | 16        |

{% hint style="warning" %}
The VNet range must not overlap with any network it will connect to (for example, an on-premises network), or routing problems result.
{% endhint %}

Separate VNets can isolate infrastructure by workload or organizational entity.

```
Region
└── Virtual network (10.0.0.0/16)
    ├── Subnet A
    └── Subnet B
```

### Default routing

Subnets use [default routes](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#default) that map destination ranges to targets. The most specific matching route wins. [Custom route tables](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#user-defined) override the defaults.

| Destination   | Target                     |
| ------------- | -------------------------- |
| `10.0.0.0/16` | Virtual network (internal) |
| `0.0.0.0/0`   | Internet                   |

### Enabling internet access

Every VM needs at least one network interface card (NIC), and each NIC attaches to a single subnet. NICs get private IP addresses by default, used for intra-VNet traffic.

| Option                                              | Behavior                                                                                                         |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Default (no configuration)                          | Subnet has no internet access                                                                                    |
| Network address translation (NAT) gateway on subnet | Stateful; hosts can initiate outbound connections and receive responses, but are not reachable from the internet |
| Public IP on the VM's NIC                           | Host is directly reachable from the internet                                                                     |

See [virtual network IP addressing](https://learn.microsoft.com/en-us/azure/virtual-network/network-overview#ip-addresses).

### Restricting network traffic

Resources in a VNet communicate freely by default. [Network security groups](https://learn.microsoft.com/en-us/azure/virtual-network/network-overview#network-security-groups) (NSGs) add security boundaries inside a VNet.

| Property         | Detail                                                                                                           |
| ---------------- | ---------------------------------------------------------------------------------------------------------------- |
| State            | Stateful                                                                                                         |
| Rule basis       | Access control list (ACL) rules matching ports, protocols, and source/destination IPs, with allow or deny action |
| Direction        | Inbound or outbound, set per rule                                                                                |
| Association      | Single NICs or entire subnets                                                                                    |
| Processing order | Lowest priority number first; processing stops at the first match                                                |

Example rule:

| Field       | Value                               |
| ----------- | ----------------------------------- |
| Action      | Deny                                |
| Source      | `203.0.113.4/32:*` (`*` = any port) |
| Destination | `10.0.1.1:443`                      |
| Protocol    | TCP                                 |

This blocks Hypertext Transfer Protocol Secure (HTTPS) traffic from one external IP to a NIC in the VNet.

{% hint style="info" %}
NSG rules are processed by priority number, so a broad low-numbered rule can shadow a more specific higher-numbered one. Plan priorities before adding rules.
{% endhint %}

Related features beyond the lab scope:

| Service                                                                                                   | Function                                                                                                                                                                                    |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Azure Firewall](https://learn.microsoft.com/en-gb/azure/firewall/overview)                               | Stateful managed firewall restricting traffic entering the VNet for layered security                                                                                                        |
| [Azure DDoS Protection](https://learn.microsoft.com/en-gb/azure/ddos-protection/ddos-protection-overview) | Continuously monitors traffic on enrolled VNets and automatically mitigates distributed denial of service (DDoS) attacks                                                                    |
| [Azure Bastion](https://learn.microsoft.com/en-gb/azure/bastion/bastion-overview)                         | Managed Secure Shell (SSH) and Remote Desktop Protocol (RDP) access to VMs from the portal over Transport Layer Security (TLS); VMs need no public IP and NSGs need no external allow rules |

### Connecting networks

| Service                                                                                                             | Function                                                                                  |
| ------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| [Virtual network peering](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview) | Connects VNets over the low-latency Azure backbone                                        |
| [VPN Gateway](https://learn.microsoft.com/en-GB/azure/vpn-gateway/vpn-gateway-about-vpngateways)                    | Encrypted traffic between Azure VNets and on-premises networks over the internet          |
| [Azure ExpressRoute](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-introduction)                | Private, high-throughput physical connection between on-premises and Azure via a provider |
| [Azure Private Link](https://learn.microsoft.com/en-us/azure/private-link/private-link-overview)                    | Connects Azure services to VNet resources without public IPs                              |

## Viewing and configuring virtual network resources

### Managing virtual networks and subnets

1. Open the **Virtual Networks** service and select **Create** in the command bar.
2. On the **Basics** tab, set subscription, resource group, and name.
3. On the **IP addresses** tab, configure address spaces and subnets.

| Task                          | Control                                                             |
| ----------------------------- | ------------------------------------------------------------------- |
| Edit default address space    | Change starting IP and mask directly                                |
| Add address space             | **Add IPv4 address space** or **Add IPv6 address space**            |
| Delete address space          | Delete button (a VNet requires at least one)                        |
| Manage subnets at creation    | **Add a subnet**, pencil (edit), trash can (delete)                 |
| Manage subnets after creation | VNet resource menu, **Subnets**, then **Subnet** in the command bar |

A subnet requires only a name and an address range within the VNet's range. Subnets are sub-resources with no service page of their own, so they are viewable only per VNet.

### Public IP addresses

Public IPs are managed as an independent service because several other services use them. Creation requires a region and a stock-keeping unit (SKU).

{% hint style="info" %}
A SKU is a purchase tier for a resource type, with different scaling, features, and pricing. Load balancers, for example, offer Basic and Standard SKUs.
{% endhint %}

The public IP SKU must match the SKU of the resource it attaches to. IPs associated with a NAT gateway must use the Standard SKU.

### NAT gateways

NAT gateways have their own service and use public IPs to reach the internet on behalf of an associated VNet.

| Requirement            | Where Configured                                         |
| ---------------------- | -------------------------------------------------------- |
| At least one public IP | **Outbound IP** tab during creation                      |
| At least one subnet    | **Subnet** tab during creation, or reconfigure afterward |

***
