# Platform as a Service (PaaS)

## Platform as a Service (PaaS)

In the Platform as a Service (PaaS) model, the provider configures and manages networking, servers, storage, operating systems, databases, and middleware, leaving the customer responsible only for their own data and application deployment, which typically requires minimal configuration.

PaaS is frequently paired with Infrastructure as a Service (IaaS), with the customer managing an even smaller portion of the stack than under IaaS alone.

| Model | Best Suited For                                                                                                       |
| ----- | --------------------------------------------------------------------------------------------------------------------- |
| IaaS  | Organizations needing flexibility to build custom applications                                                        |
| PaaS  | Organizations wanting to reduce system administration overhead by building on common operating systems and middleware |

PaaS was the fastest-growing cloud service model, with year-over-year growth exceeding 16% according to [Gartner](https://www.gartner.com) analysis.

| Service Model | Revenue Trend (2019 to 2020)         |
| ------------- | ------------------------------------ |
| PaaS          | Grew from approximately $37B to $44B |
| SaaS          | Grew, by a smaller margin than PaaS  |
| IaaS          | Grew, by a smaller margin than PaaS  |

## PaaS security

PaaS deployments are configured by the provider's specialists, keeping software current and security tightly managed, but the model introduces specific risks. PaaS solutions are not natively compatible with many legacy systems; the configuration changes required for compatibility can require costly additions to the customer's IT environment and introduce attack vectors if misconfigured.

Since customer data resides on provider-controlled infrastructure, provider-side security gaps directly affect the customer:

| Security Gap                              | Prevalence (as of 2019)                   |
| ----------------------------------------- | ----------------------------------------- |
| Data encrypted at rest                    | Offered by roughly 1 in 10 PaaS providers |
| Multi-factor authentication (MFA) offered | Offered by 18% of providers               |

| Tool                                      | Function                                                                                                                     |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Cloud Access Security Broker (CASB)       | Monitors use of unauthorized cloud services, restricts user access, encrypts data at rest, and enforces data security policy |
| Cloud Workload Protection Platform (CWPP) | Focused primarily on server workload protection; also applies malware protection and log monitoring for PaaS customers       |
| Cloud Security Posture Management (CSPM)  | Audits the cloud estate for security issues, applies threat protection, and identifies compliance gaps                       |

## Advantages of PaaS

* Lets developers focus solely on application development rather than infrastructure.
* Reduces the need for dedicated infrastructure and network teams.
* Is configured and maintained by the provider's specialists, removing the customer's software maintenance burden.
* Scales easily and deploys cost-effectively.
* Delivers security backed by the provider's dedicated budget and skillset.

## Disadvantages of PaaS

* Can cost more than an equivalent infrastructure-based (IaaS) solution.
* Offers limited configuration flexibility.
* Creates vendor lock-in on public PaaS, since the provider dictates the underlying technologies available.
* May introduce runtime issues if the provider's platform doesn't support the customer's desired language or framework.

***
