# AWS: Introduction to Security Groups

## What are security groups?

An Amazon Web Services (AWS) [security group](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html) is a virtual firewall attached to an instance. Its rules define which inbound and outbound traffic is permitted to and from that instance.

| Attribute            | Behavior                                                                                                                          |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Scope                | Applies to machine instances running on AWS                                                                                       |
| Traffic covered      | All traffic, including between instances on the same subnet; instances on one subnet cannot communicate unless explicitly allowed |
| Minimum per instance | At least one security group                                                                                                       |
| Maximum per instance | Multiple groups allowed, to apply different rules to different network interfaces                                                 |
| Changes              | Made in the AWS console and applied automatically                                                                                 |

## Security group rules

Rules match on the standard firewall fields: source address, destination address, port, and protocol.

| Property               | Behavior                                                                      | Security Implication                                                                                         |
| ---------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| Permissive only        | Rules only allow traffic; explicit deny rules are not possible                | A new custom group with no inbound rules permits no inbound traffic, so instances are locked down by default |
| Default outbound       | New groups allow all outbound traffic                                         | Remove this rule and replace it with narrower outbound rules                                                 |
| Stateful               | Response traffic for established connections is permitted regardless of rules | Replies to outbound requests return without a matching inbound rule, enabling two-way communication          |
| Default security group | Pre-existing group that allows all inbound and outbound traffic               | Does not share the restrictive defaults of a custom group; assign a custom group instead                     |

{% hint style="warning" %}
The default security group is fully open in both directions. Leaving an instance on it removes the deny-by-default protection that a custom group provides.
{% endhint %}

#### Field Notes

Rule anatomy as shown in the console:

| Field                                     | Example Values                                                |
| ----------------------------------------- | ------------------------------------------------------------- |
| Type                                      | Custom ICMP, Custom UDP, Custom TCP, RDP, MS SQL, All traffic |
| Protocol                                  | Echo Reply, Timestamp, UDP, TCP, All                          |
| Port Range                                | `161`, `80`, `3389`, `1433`, `0-65535`, N/A (ICMP)            |
| Source (inbound) / Destination (outbound) | Anywhere, My IP, Custom CIDR (for example `172.31.3.2/32`)    |

Common services referenced in rules:

| Service                                   | Protocol | Port |
| ----------------------------------------- | -------- | ---- |
| HTTP                                      | TCP      | 80   |
| RDP (Remote Desktop Protocol)             | TCP      | 3389 |
| SNMP (Simple Network Management Protocol) | UDP      | 161  |
| MS SQL                                    | TCP      | 1433 |

#### Worked example: reading a rule set

Inbound rules on `web01`:

| Rule | Type        | Protocol   | Port Range | Source          | Effect                                    |
| ---- | ----------- | ---------- | ---------- | --------------- | ----------------------------------------- |
| 1    | Custom ICMP | Echo Reply | N/A        | Anywhere        | Allows ICMP echo replies from any address |
| 2    | Custom UDP  | UDP        | 161        | `172.31.3.2/32` | Allows SNMP from one host only            |
| 3    | Custom TCP  | TCP        | 80         | Anywhere        | Allows HTTP from any address              |
| 4    | RDP         | TCP        | 3389       | `172.31.3.2/32` | Allows RDP from one host only             |

Outbound rules on `web01`:

| Rule | Type        | Protocol  | Port Range | Destination        | Effect                                        |
| ---- | ----------- | --------- | ---------- | ------------------ | --------------------------------------------- |
| 1    | All traffic | All       | 0-65535    | `198.51.100.25/32` | Allows all traffic to one address only        |
| 2    | MS SQL      | TCP       | 1433       | Anywhere           | Allows SQL Server connections to any address  |
| 3    | Custom ICMP | Timestamp | N/A        | Anywhere           | Allows ICMP timestamp requests to any address |

Points to check when analyzing a rule set:

1. Any traffic not matched by an allow rule is dropped, since there are no deny rules.
2. Reply traffic for allowed connections needs no separate rule, due to stateful tracking.
3. A `/32` CIDR restricts a rule to exactly one host; `Anywhere` opens it to all addresses.
4. Broad rules such as All traffic or outbound 1433 to `Anywhere` widen the exfiltration and lateral movement surface.

***
