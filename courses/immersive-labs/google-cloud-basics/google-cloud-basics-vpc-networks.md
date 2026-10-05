# Google Cloud Basics: VPC Networks

## Summary

[Google Cloud Virtual Private Cloud (VPC)](https://cloud.google.com/vpc/docs/vpc) provides logically isolated IP address space for Google Cloud resources. VPC networking combines global networks, regional subnets, routing, internal and external IP addressing, DNS, Cloud NAT, and firewall rules.

## Prerequisites

| Capability                            | Required Condition                                                | Why It Matters                                     |
| ------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------- |
| Google Cloud fundamentals             | Understand projects, regions, zones, and the Google Cloud console | Network resources use different geographic scopes  |
| IP addressing                         | Understand IPv4 and private address ranges                        | Subnets allocate internal addresses to workloads   |
| Classless Inter-Domain Routing (CIDR) | Understand notation such as `/24`                                 | CIDR defines subnet size and route specificity     |
| Firewalls                             | Understand ingress, egress, protocols, and ports                  | VPC firewall rules control allowed network traffic |

## Virtual Private Cloud networks

A Google Cloud VPC network is a logically isolated network within Google Cloud infrastructure.

VPC components use different scopes:

| Component            | Scope    | Relationship                                       |
| -------------------- | -------- | -------------------------------------------------- |
| VPC network          | Global   | Can contain subnets in multiple regions            |
| Subnet               | Regional | Belongs to a VPC and spans all zones in its region |
| Virtual machine (VM) | Zonal    | Connects to a regional subnet                      |

```
VPC network
Global
 |
 +-- Subnet A
 |   Region A
 |    |
 |    +-- VM
 |        Zone A
 |
 +-- Subnet B
     Region B
      |
      +-- VM
          Zone B
```

Resources in different regions can communicate using private IP addresses when they belong to the same VPC. Explicit VPC peering is not required for communication merely because the resources are in different regions.

Google Cloud supports two subnet creation modes:

| Mode        | Subnet Creation                             | Address Control                                    | Conversion                       |
| ----------- | ------------------------------------------- | -------------------------------------------------- | -------------------------------- |
| Auto mode   | Automatically creates one subnet per region | Uses predefined ranges from `10.128.0.0/9`         | Can convert to custom mode       |
| Custom mode | No automatic subnets                        | Administrator chooses region, CIDR range, and size | Cannot convert back to auto mode |

**Auto mode VPC**

* Creates one subnet per region automatically.
* Uses predefined address ranges within `10.128.0.0/9`.
* Adds subnets as new Google Cloud regions become available.
* Can also contain manually created custom subnets.
* New projects can include a default auto mode VPC unless that behavior is disabled.
* The default VPC includes basic IPv4 firewall rules, but not default IPv6 firewall rules.

**Custom mode VPC**

* Creates no subnets automatically.
* Gives full control over subnet regions.
* Gives full control over subnet IP ranges.
* Gives full control over CIDR sizes.
* Supports deliberate network segmentation and address planning.

### IP address planning

CIDR planning affects scalability, routing, hybrid connectivity, and the risk of address conflicts.

Examples:

| CIDR          | Number of Addresses |
| ------------- | ------------------: |
| `10.0.0.0/16` |              65,536 |
| `10.0.1.0/24` |                 256 |
| `10.0.0.0/28` |                  16 |

Assign non-overlapping private CIDR ranges when networks might later be interconnected.

Relevant connectivity mechanisms include:

* [Cloud VPN](https://cloud.google.com/network-connectivity/docs/vpn)
* [VPC Network Peering](https://cloud.google.com/vpc/docs/vpc-peering)
* [Cloud Interconnect](https://cloud.google.com/network-connectivity/docs/interconnect)

Example segmentation:

```
10.0.0.0/16
 |
 +-- 10.0.1.0/24   Application tier
 |
 +-- 10.0.2.0/24   Database tier
 |
 +-- 10.0.3.0/24   Management tier
```

Private address ranges are not routable directly over the public internet.

Custom mode VPCs can use non-contiguous subnet ranges, allowing the network to expand without requiring a single rigid hierarchical address layout.

### Subnets in Google Cloud

In Google Cloud, **subnet** and **subnetwork** refer to the same resource.

A subnet:

* belongs to a VPC
* exists in one region
* spans every zone in that region
* defines one or more IP address ranges

Resources deployed into subnets include:

* Compute Engine VMs
* Google Kubernetes Engine (GKE) workloads
* internal load balancers

Google Cloud subnets support primary and secondary IP ranges:

| Range              | Purpose                                                                  |
| ------------------ | ------------------------------------------------------------------------ |
| Primary IP range   | Main subnet range used for internal addresses such as VM primary IPs     |
| Secondary IP range | Optional additional range for workloads requiring separate address pools |

Each VM receives a primary internal IP address from its subnet's primary range.

Secondary ranges can support workloads such as GKE where separate IP pools are required for different traffic or service components.

#### Public vs private subnets in practice

Google Cloud does not formally mark a subnet as **public** or **private**. The practical distinction depends on the resource's external IP configuration and routing path.

| Resource Configuration              | Practical Behavior                                           |
| ----------------------------------- | ------------------------------------------------------------ |
| External IP assigned                | Can use the built-in internet gateway                        |
| No external IP, Cloud NAT available | Can initiate outbound internet connections through Cloud NAT |
| No external IP, no Cloud NAT        | No default path to the internet                              |

Google Cloud automatically provides an implicit internet gateway and a default route:

`0.0.0.0/0`

A VM with an external IP can use that route directly:

```
VM
 |
 | external IP
 v
0.0.0.0/0
 |
 v
Google Cloud internet gateway
 |
 v
Internet
```

A VM without an external IP cannot use the internet gateway directly. It can use Cloud NAT instead:

```
VM
 |
 | internal IP only
 v
Cloud NAT
 |
 v
Internet
```

A resource should be considered **public** when it has an external IP address, regardless of the subnet in which it resides.

A resource without an external IP is **private**. Outbound internet access then requires Cloud NAT.

If Cloud NAT is configured:

* resources without external IPs use Cloud NAT
* resources with external IPs bypass Cloud NAT and use their own external addresses

For a workload that should have no internet access, omit both:

* an external IP address
* Cloud NAT connectivity

#### Purposes of subnets

A subnet can have a defined **purpose** that reserves its IP range for a specific Google Cloud networking feature.

Subnet purposes help enforce feature-specific requirements through API validation, quota handling, logging, billing, and resource-use restrictions.

| Purpose                 | Value                     | Use                                                        |
| ----------------------- | ------------------------- | ---------------------------------------------------------- |
| Regular                 | `PRIVATE` or `NONE`       | General workloads                                          |
| Private Service Connect | `PRIVATE_SERVICE_CONNECT` | Private service publishing or consumption                  |
| Proxy-only              | `PROXY_ONLY`              | Proxy-based Application Load Balancers                     |
| Private NAT             | `PRIVATE_NAT`             | Private NAT infrastructure                                 |
| Peer migration          | `PEER_MIGRATION`          | Temporary VPC Peering to Private Service Connect migration |

**Regular**

Used for ordinary workloads such as:

* VMs
* GKE nodes
* Cloud Functions

CLI and API representation:

`PRIVATE`

Console representation when no specialized purpose is selected:

`NONE`

**Private Service Connect**

[Private Service Connect](https://cloud.google.com/vpc/docs/private-service-connect) provides private IP-based connectivity between service consumers and producers.

Example:

```
Consumer VPC
     |
     v
Private Service Connect
     |
     v
Managed service
```

It can provide private access to services such as Cloud SQL without ordinary VPC Network Peering.

**Proxy-only**

`PROXY_ONLY` is required by proxy-based load-balancing deployments, including applicable:

* regional Application Load Balancers
* cross-region Application Load Balancers
* internal Application Load Balancers
* external Application Load Balancers

These load balancers use [Envoy](https://www.envoyproxy.io/) internally.

A proxy-only subnet reserves addresses for the proxy infrastructure rather than general workloads.

**Private NAT**

`PRIVATE_NAT` reserves a subnet for Cloud NAT operating in Private NAT mode.

If a Private NAT gateway requires such a subnet and the subnet does not have the correct purpose, the API rejects the configuration.

At least one suitable Private NAT subnet is required in each region where Private NAT is needed.

**Peer migration**

`PEER_MIGRATION` supports temporary migration from VPC Network Peering to Private Service Connect.

These subnets are transitional and should be removed after migration completes.

## Routes

[Google Cloud VPC routes](https://cloud.google.com/vpc/docs/routes) determine where packets are sent.

A route primarily contains:

* a destination range
* a target or next hop

Example:

| Destination   | Target                   |
| ------------- | ------------------------ |
| `10.1.0.0/26` | Local VPC network        |
| `0.0.0.0/0`   | Default internet gateway |

Traffic destined for `10.1.0.0/26` uses the local subnet route.

Traffic that does not match a more specific route can use:

`0.0.0.0/0`

When multiple routes match, Google Cloud uses the route with the most specific destination prefix.

```
Destination: 10.1.0.42

Matches:
0.0.0.0/0
10.1.0.0/16
10.1.0.0/24
      |
      v
10.1.0.0/24 selected
```

Google Cloud automatically creates several route types:

| Route Type             | Behavior                                                         |
| ---------------------- | ---------------------------------------------------------------- |
| Subnet route           | Created automatically for subnet address ranges                  |
| Default internet route | `0.0.0.0/0`, normally directed toward the internet gateway       |
| Peering route          | Created for reachable address ranges through VPC Network Peering |

Creating a subnet automatically creates the routing necessary for its address range.

The default route provides a potential path toward the internet, but a VM can use it only when the VM has:

* an external IP address, or
* applicable Cloud NAT connectivity

Without either, internet-bound traffic cannot use the default internet path.

Peering routes are created when VPC networks are connected using VPC Network Peering. The participating networks must use non-overlapping internal address ranges.

### Custom routes

Google Cloud supports static, policy-based, and dynamic custom routes.

| Route Type   | Decision Basis                                      | Typical Use                                |
| ------------ | --------------------------------------------------- | ------------------------------------------ |
| Static       | Fixed destination and next hop                      | VPNs, VLAN attachments, network appliances |
| Policy-based | Source, destination, protocol, and other attributes | Granular traffic steering                  |
| Dynamic      | Routes learned through BGP                          | Hybrid networking                          |

**Static routes**

Static routes are manually defined fixed paths.

Common uses include directing traffic through:

* VPN tunnels
* Virtual Local Area Network (VLAN) attachments
* virtual network appliances

**Policy-based routes**

Policy-based routes provide more control than destination-only routing by considering attributes such as:

* source IP address
* destination IP address
* protocol

Example:

```
Sensitive traffic
      |
      v
Security scanner
      |
      v
Destination

Ordinary traffic
      |
      v
Normal route
```

**Dynamic routes**

Dynamic routes are learned through Border Gateway Protocol (BGP).

[Cloud Router](https://cloud.google.com/network-connectivity/docs/router/concepts/overview) can learn on-premises routes when Google Cloud is connected through:

* Cloud VPN
* Cloud Interconnect

### Route evaluation order

Google Cloud evaluates potential routes in stages.

1. **Special routing paths**
   * Reserved internal paths such as the metadata server take precedence.
   * Matching such a path stops further route evaluation.
2. **Policy-based routes**
   * Matching policy-based routes are evaluated according to their priority.
   * If no policy-based route matches, evaluation continues.
3. **Subnet routes**
   * Local, peering, or [Network Connectivity Center](https://cloud.google.com/network-connectivity/docs/network-connectivity-center) subnet routes are evaluated.
   * If the destination matches and a corresponding resource exists, the packet is routed there.
   * Hybrid subnet evaluation can continue if there is no matching resource.
4. **Most-specific custom route**
   * Remaining static and dynamic routes are compared.
   * The most specific destination prefix is preferred.
   * The source material describes preference as local, then Network Connectivity Center, then peering when applicable.
5. **Default route**
   * If no more-specific path applies, the default route can be used.
   * This is normally `0.0.0.0/0`.

Static, dynamic, and default routes use a priority value from:

`0` to `65535`

Lower value means higher priority.

Priority resolves competing routes when route specificity is otherwise equal.

Example:

| Route   | Destination    | Priority | Result           |
| ------- | -------------- | -------: | ---------------- |
| Route A | `10.20.0.0/16` |    `800` | Lower preference |
| Route B | `10.20.0.0/16` |    `600` | Selected         |

Policy-based routes have their own priority system for resolving multiple matching policy routes.

## DNS in Google Cloud VPC networks

The Domain Name System (DNS) maps names to IP addresses. Google Cloud VPC networks include built-in internal DNS, while [Cloud DNS](https://cloud.google.com/dns/docs/overview/) provides additional capabilities such as private zones and forwarding.

VMs in the same VPC can resolve internal hostnames.

Linux VMs send DNS requests through the metadata server:

`169.254.169.254`

On Windows VMs, the default gateway proxies DNS requests to the metadata server.

```
Linux VM
   |
   | DNS
   v
169.254.169.254
   |
   +-- Internal DNS
   |
   +-- Public DNS resolution
```

{% hint style="danger" %}
VPC firewall rules do not apply to traffic from a VM to the metadata server at `169.254.169.254`, including DNS traffic. Because the metadata server can forward DNS queries to Google Public DNS, DNS can remain a data-exfiltration path even when ordinary firewall egress is restricted.
{% endhint %}

[Cloud DNS policies](https://cloud.google.com/dns/docs/server-policies-overview) can mitigate this risk by controlling public DNS resolution and enforcing internal DNS behavior.

```
Restricted VM
   |
   +--X--> Ordinary blocked egress
   |
   +------> 169.254.169.254
                 |
                 v
              DNS query
```

Firewall-based egress controls should therefore not be assumed to block DNS communication through the metadata server.

## Internal IP addresses

Every VM requires at least one virtual network interface card (**vNIC**) to connect to a VPC subnet.

Each vNIC:

* belongs to one subnet
* receives a primary internal IP from that subnet
* uses that internal IP for VPC communication

Example:

```
VM
 |
 +-- vNIC
      |
      +-- Subnet: 10.10.1.0/24
      |
      +-- Internal IP: 10.10.1.10
```

Internal IP addresses provide private communication within the VPC and connected networks.

## External IP addresses

A VM that must be directly reachable from the internet can receive an external IP address on its vNIC.

The VM still retains its internal IP for VPC communication.

```
VM
 |
 +-- Internal IP -> VPC communication
 |
 +-- External IP -> Internet communication
```

External IP addresses can be ephemeral or static:

| Type      | Behavior                                                                 |
| --------- | ------------------------------------------------------------------------ |
| Ephemeral | Temporarily assigned and can change when the VM is stopped and restarted |
| Static    | Reserved for a project and remains fixed until explicitly released       |

Typical static-IP use cases include:

* stable public endpoints
* DNS records
* allowlisting
* monitoring
* security attribution

## Cloud NAT

[Cloud NAT](https://cloud.google.com/nat/docs/overview) allows workloads without external IP addresses to initiate connections outside their VPC while avoiding direct unsolicited inbound internet exposure.

Public NAT translates internal addresses to external addresses.

```
Private VM
10.10.1.10
    |
    v
Cloud NAT
    |
    v
External NAT IP
    |
    v
Internet
```

Cloud NAT is stateful. Return traffic belonging to an established translated connection is mapped back to the originating workload.

Unlike a traditional NAT appliance deployed inside a subnet, Cloud NAT operates at the regional edge of the VPC.

Characteristics:

* regional service
* can serve multiple selected subnets
* centrally managed
* does not require a NAT VM or gateway appliance inside every subnet
* can use a shared pool of external IP addresses

Cloud NAT applies only to configured resources or subnet ranges.

VMs with external IP addresses bypass Public NAT because they already have a direct internet path.

Typical workloads using Cloud NAT include:

* backend services
* database VMs
* internal systems requiring software updates
* private systems that call external APIs

### How NAT works

Cloud NAT performs IP and port translation.

Example outbound connection:

```
Internal:
10.10.1.10:49152
        |
        v
    Cloud NAT
        |
        v
    External:
203.0.113.10:30001
        |
        v
Remote service
```

| Translation      | Function                                                                |
| ---------------- | ----------------------------------------------------------------------- |
| IP translation   | Replaces the VM's internal source IP with an external NAT IP            |
| Port translation | Maps the VM source port to an available port associated with the NAT IP |

Cloud NAT tracks the translated external IP and port pair.

When the remote system replies:

```
203.0.113.10:30001
        |
        v
Cloud NAT mapping
        |
        v
10.10.1.10:49152
```

Because port numbers are part of the translation state, many VMs can share the same external IP while maintaining separate connections.

### Cloud Router

Cloud NAT requires a [Cloud Router](https://cloud.google.com/network-connectivity/docs/router/concepts/overview).

For Cloud NAT, Cloud Router acts as the control point holding the NAT configuration.

Cloud Router is not the packet-forwarding path for NAT traffic.

```
Control plane

Cloud Router
     |
     v
Cloud NAT configuration


Data plane

VM ------------> Cloud NAT ------------> Internet
```

Cloud Router also supports dynamic routing for hybrid networks, including BGP-based connectivity.

### Public and private NAT

Google Cloud distinguishes Public NAT from Private NAT.

| NAT Type    | Translation                                      | Purpose                                            |
| ----------- | ------------------------------------------------ | -------------------------------------------------- |
| Public NAT  | Private IP to public IP                          | Outbound internet connectivity                     |
| Private NAT | One private IP range to another private IP range | Private network connectivity requiring translation |

**Public NAT**

Public NAT allows resources without external IP addresses to initiate internet connections.

The workload remains without a directly assigned external IP.

```
Private VM
   |
   v
Public NAT
   |
   v
Public NAT IP
   |
   v
Internet
```

**Private NAT**

Private NAT performs translation between private address ranges without involving the public internet.

Relevant use cases include:

* hybrid networking
* multi-region architectures
* overlapping private address spaces
* private connectivity between separately addressed environments

#### IP address allocation

NAT external addresses can be allocated automatically or manually.

| Mode          | Behavior                                              | Best For                                                        |
| ------------- | ----------------------------------------------------- | --------------------------------------------------------------- |
| Automatic     | Google Cloud assigns and manages addresses            | Environments that do not require fixed source IPs               |
| Manual/static | Specific external addresses are reserved and assigned | Allowlists, compliance, monitoring, and predictable attribution |

Static NAT IP addresses improve consistency in:

* logs
* Security Information and Event Management (SIEM) correlation
* network allowlists
* security monitoring

#### Port allocation

Cloud NAT can allocate translated ports statically or dynamically.

| Mode                    | Behavior                                       | Characteristic                            |
| ----------------------- | ---------------------------------------------- | ----------------------------------------- |
| Static port allocation  | Each VM receives a fixed number of ports       | Predictable allocation                    |
| Dynamic port allocation | Ports increase or decrease according to demand | Better utilization for variable workloads |

Static port allocation is the default described for Public NAT.

Dynamic port allocation is the default described for Private NAT.

Dynamic allocation:

* reduces unused port capacity
* requires less manual tuning
* adapts to changing demand
* can introduce slight allocation delay during sudden traffic increases

#### Configuration considerations

Use static IP addresses and predictable port allocation when:

* stable source identity is required
* external systems use allowlists
* compliance requires predictable network attribution
* SIEM visibility is important
* traffic behavior is relatively consistent

Use dynamic allocation when:

* traffic volume varies substantially
* utilization efficiency is important
* reducing manual capacity management is preferred

## Firewall rules

[Google Cloud VPC firewall rules](https://cloud.google.com/firewall/docs/firewalls) control ingress and egress traffic for VPC workloads.

Every VPC has two implied firewall rules that cannot be removed:

| Rule                     | Effect                                            | Priority |
| ------------------------ | ------------------------------------------------- | -------: |
| Implied deny-all ingress | Blocks incoming traffic unless explicitly allowed |  `65535` |
| Implied allow-all egress | Allows outgoing traffic unless explicitly denied  |  `65535` |

The default VPC also includes automatically created firewall rules, including a rule permitting internal communication.

A custom mode VPC does not automatically include those additional convenience rules. Internal traffic must be explicitly allowed where required.

Google Cloud VPC firewall rules are **stateful**.

If an outbound connection is permitted, corresponding response traffic is automatically allowed.

```
VM
 |
 | permitted outbound connection
 v
Remote host
 |
 | return traffic
 v
VM

Return traffic is allowed as part of the established state.
```

Firewall-rule behavior is determined by several properties:

| Property                  | Purpose                                            |
| ------------------------- | -------------------------------------------------- |
| Priority                  | Determines which matching rule takes precedence    |
| Direction                 | Specifies ingress or egress                        |
| Action                    | Allows or denies matching traffic                  |
| Target                    | Identifies affected workloads                      |
| Source/destination filter | Identifies matching peer traffic                   |
| Protocol                  | Specifies TCP, UDP, ICMP, etc.                     |
| Port                      | Optionally restricts matching ports or port ranges |

**Priority**

Valid range:

`0` to `65535`

Lower values have higher priority.

The implied firewall rules use priority:

`65535`

Once traffic matches the applicable rule, that rule's action is applied and further rule processing stops.

**Direction**

| Direction | Meaning                    |
| --------- | -------------------------- |
| Ingress   | Traffic entering workloads |
| Egress    | Traffic leaving workloads  |

**Action**

A rule can:

* allow traffic
* deny traffic

**Targets**

Firewall rules can target:

* all instances in the VPC
* instances with specific network tags
* instances associated with a service account

**Source and destination filters**

Depending on rule direction, filtering can use:

* IP ranges
* network tags
* service accounts

Protocol and port examples:

`TCP:22`

`UDP:1000-2000`

A firewall rule is defined at the VPC level and applied to VM instances according to its targets. Rules are not attached directly to a subnet or individual network interface.

```
VPC firewall rule
       |
       +-- All instances
       |
       +-- Network-tagged instances
       |
       +-- Service-account-associated instances
```

Rule priority must be designed carefully because a broader higher-priority rule can change the effective security behavior of more specific lower-priority rules.

## Viewing and configuring virtual network resources

The Google Cloud console provides centralized interfaces for managing:

* VPC networks
* subnets
* IP addresses
* routes
* Cloud NAT
* firewall rules
* related monitoring

### Managing VPC networks and subnets

The **VPC networks** console is used to create and manage VPCs and their subnets.

To create a VPC network:

1. Open the VPC networks section.
2. Select **Create VPC network**.
3. Choose the subnet creation mode.
4. Define required subnets.
5. Select subnet regions.
6. Define IP ranges and CIDR sizes.
7. Review the resulting network configuration.

Auto mode provides automatic regional subnets.

Custom mode provides explicit control over subnet placement and address space.

### Organizing and reserving IP addresses

The **IP addresses** section manages static and dynamic internal and external IP addresses.

To reserve a static address:

1. Open **Reserve a static address**.
2. Provide an address name.
3. Choose internal or external addressing.
4. Select the IP version.
5. Choose regional or global scope.
6. Attach the address to a resource or leave it reserved for later use.

Static addresses can be associated with resources such as:

* VMs
* load balancers

### Creating and viewing Cloud NAT gateways

The Cloud NAT console shows configured NAT gateways and properties such as:

* operational status
* associated VPC
* region
* Public NAT or Private NAT mode
* associated Cloud Router

To create a Cloud NAT gateway:

1. Provide a name.
2. Select Public NAT or Private NAT.
3. Select the VPC network.
4. Select the region.
5. Select an existing Cloud Router.
6. Define which workloads or address ranges use NAT.
7. Select the NAT IP allocation.
8. Configure applicable NAT rules.

Reserved static IP addresses can be assigned where predictable NAT source addresses are required.

### Controlling network access with firewall rules

The firewall interface manages traffic controls for VPC workloads.

To create a firewall rule:

1. Select **Create a firewall rule**.
2. Choose ingress or egress.
3. Select allow or deny.
4. Set the rule priority.
5. Define target workloads.
6. Configure source or destination criteria.
7. Select the protocol.
8. Configure required ports or port ranges.
9. Verify interactions with other rules and implied VPC behavior.

By default, ingress is blocked by the implied deny rule unless another applicable rule allows it.

***
