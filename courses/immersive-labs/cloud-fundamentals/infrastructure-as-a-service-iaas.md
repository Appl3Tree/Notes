# Infrastructure as a Service (IaaS)

## Infrastructure as a Service (IaaS)

In the Infrastructure as a Service (IaaS) model, the cloud provider hosts core compute components including servers, storage, switches, and routers, along with managed databases, integrations, storage methods, and pre-configured operating system images that let customers stand up virtualized infrastructure quickly. This removes the capital cost of building on-site infrastructure. Large providers such as [Amazon Web Services](https://aws.amazon.com), [Microsoft Azure](https://azure.microsoft.com), and [Google Cloud Platform](https://cloud.google.com) also offer configurable logging, billing, and security controls for these resources.

## IaaS security

IaaS follows a shared responsibility model: the provider secures the cloud itself (the underlying physical infrastructure, e.g. bare-metal servers), while the customer secures workloads within the cloud (configuration of virtual devices). The customer retains oversight of and access to their IaaS platform rather than depending entirely on the provider's staff.

Misconfigured IaaS creates data leakage risk and can violate data protection requirements such as the General Data Protection Regulation (GDPR), the Health Insurance Portability and Accountability Act (HIPAA), and the Payment Card Industry Data Security Standard (PCI DSS), particularly where infrastructure is shared with other tenants.

| Mitigation                          | Reduces                                                                | Notes                                                                                                                                              |
| ----------------------------------- | ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cloud Access Security Broker (CASB) | Data leakage and unauthorized access from misconfigured or shared IaaS | Sits between end users or on-premises infrastructure and the IaaS provider; proxies traffic, encrypts data at rest, and provides threat protection |

## IaaS costs

| Deployment Model                        | Best For                                                                                                                   | Avoid When                                                                                                              |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Public cloud IaaS (pay-as-you-go, PAYG) | Variable or spiky demand; avoiding upfront capital cost                                                                    | Consistently high, steady-state resource usage where PAYG billing exceeds the cost of an in-house alternative over time |
| Private/in-house IaaS                   | Consistently high steady-state usage; retaining full control over cloud security rather than trusting an external provider | Organizations needing rapid elasticity or minimal upfront investment                                                    |

## Advantages of IaaS

IaaS deploys quickly with no installation cost, and infrastructure components interconnect without physical network cabling, since configuration is handled through the provider's interface. Ongoing management of the underlying infrastructure is handled by the provider, no hardware needs to be purchased upfront, and hourly or usage-based billing allows contracts to be scaled down quickly when no longer needed.

## Disadvantages of IaaS

| Disadvantage                     | Description                                                                     |
| -------------------------------- | ------------------------------------------------------------------------------- |
| Lack of ownership and visibility | Difficult to determine exactly where instances physically reside                |
| Exponential billing costs        | Additional services, storage, or function usage can rapidly increase total cost |
| Multi-tenant architecture        | Sharing bare-metal servers with other clients introduces isolation concerns     |

***
