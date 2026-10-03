# Cloud Security: Frameworks, Standards, and Guidelines

Cloud computing is now common across industries, driving the development of cloud-specific standards, frameworks, and guidelines that provide governance and assurance equivalent to traditional computing environments.

## Standards, guidelines, and frameworks – what's the difference?

| Concept                                                                                 | Definition                                                                                                                                                         | Compliance                                                                                       |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| Standard (e.g., [ISO27001](https://www.iso.org/isoiec-27001-information-security.html)) | Clearly defined, measurable requirements maintained by a body of industry experts, establishing a baseline for how something should be done                        | Mandatory for organizations required or choosing to meet it; verified through audit              |
| Guideline                                                                               | Best-practice recommendations that either precede a standard or indicate the practices needed to deliver a service; focuses on what should be done rather than how | Not mandatory, though often recommended                                                          |
| Framework                                                                               | The underlying concept on which guidance and best practices are built, typically produced by a provider to align with one or more standards                        | Not mandatory itself, but eases implementation of and compliance with the standards it aligns to |

## Cloud standards

| Standard                                                                                            | Publisher                                                                   | Scope                                                                                                                                                                             |
| --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ISO27017                                                                                            | [International Organization for Standardization (ISO)](https://www.iso.org) | Additional controls for the provision and use of cloud services, extending ISO27001 and ISO27002                                                                                  |
| ISO27018                                                                                            | ISO                                                                         | Protection of personally identifiable information (PII) for cloud service providers, extending ISO27001 and ISO27002                                                              |
| Security Guidance for Critical Areas of Focus in Cloud Computing + Cloud Controls Matrix (CCM) v4.0 | [Cloud Security Alliance (CSA)](https://cloudsecurityalliance.org)          | Accepted certification standard for cloud providers, spanning 17 domains; CCM v4.0 maps granularly to other standards such as ISO/IEC 27001, supporting multi-standard compliance |

## Cloud guidelines

#### NCSC guidelines

The UK [National Cyber Security Centre (NCSC)](https://www.ncsc.gov.uk/collection/cloud-security) publishes 14 high-level principles for reviewing and implementing cloud-based services, covering the deployment, configuration, and operation phases:

* Data in transit protection
* Asset protection and resilience
* Separation between users
* Governance framework
* Operational security
* Personnel security
* Secure development
* Supply chain security
* Secure user management
* Identity and authentication
* External interface protection
* Secure service administration
* Audit information for users
* Secure use of the service

#### NIST 800-144

[NIST 800-144](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-144.pdf), published by the US National Institute of Standards and Technology (NIST) in 2011, provides public cloud security recommendations for both cloud providers and consumers, covering:

* Governance
* Compliance
* Trust
* Architecture
* Identity and access management
* Software isolation
* Data protection
* Availability
* Incident response

#### PCI Standards Council

The [PCI Security Standards Council's cloud guidance](https://www.pcisecuritystandards.org/pdfs/PCI_SSC_Cloud_Guidelines_v3.pdf) addresses Payment Card Industry Data Security Standard (PCI DSS) compliance for merchants, service providers, and assessors operating in cloud environments, covering:

* Cloud deployment and service models
* How roles and responsibilities differ across providers and deployment types
* Guidance and examples for determining individual PCI DSS requirements
* Challenges in maintaining PCI DSS compliance in a cloud environment
* Business and technical security considerations specific to cloud

## Cloud Frameworks

The most notable cloud frameworks are published by the major cloud providers, combining best-practice recommendations with provider-specific products and features:

* [AWS Well-Architected Framework](https://aws.amazon.com/architecture/well-architected/)
* [Microsoft Cloud Adoption Framework](https://docs.microsoft.com/en-us/azure/cloud-adoption-framework/)
* [Google Cloud Architecture Framework](https://cloud.google.com/architecture/framework)

***
