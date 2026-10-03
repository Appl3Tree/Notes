# DevSecOps: Introduction

## The evolution of software development

| Methodology | Approach                                                                                                                                       | Limitation                                                                                                        |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Waterfall   | Sequential requirements definition, development, security/legal sign-off, then deployment                                                      | Too slow to preserve first-mover advantage                                                                        |
| Agile       | Continuous iteration between development and testing                                                                                           | Operations could not match development speed, creating a deployment bottleneck                                    |
| DevOps      | Merges development with information technology (IT) operations to shorten the system development life cycle and remove operational bottlenecks | Security was typically siloed to a single go/no-go gate at the end of the cycle, letting defects reach production |
| DevSecOps   | Embeds security throughout the software development lifecycle (SDLC), shared across teams rather than gated at the end                         | -                                                                                                                 |

Shifting security to the start of the life cycle ("shift left") relies on threat modeling, vulnerability reduction (e.g., enforced encryption), and continuous security-driven testing rather than a final sign-off gate.

## CI/CD and the security overlay

Continuous integration and continuous deployment (CI/CD) automates delivery: a developer commits a small change that is automatically built, tested, and deployed to a live environment. High-frequency deployers such as Spotify and Netflix push changes to production hundreds of times a day using this model.

| Pipeline Stage | Security Activity                                                                                                                                                  | Example Tools                                                               |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| Planning       | Change-impact analysis and threat modeling identify likely issues before implementation begins                                                                     | -                                                                           |
| Coding         | Integrated development environment (IDE) plugins and static analysis flag vulnerabilities as code is written or committed                                          | [Find Sec Bugs](https://github.com/find-sec-bugs/find-sec-bugs/)            |
| Building       | Software composition analysis checks dependencies for known vulnerabilities; binaries are signed (e.g., with Pretty Good Privacy (PGP) keys) to validate integrity | -                                                                           |
| Testing        | Applications are dynamically tested for vulnerabilities in application flows within a test environment                                                             | [OWASP Zed Attack Proxy](https://www.zaproxy.org/)                          |
| Releasing      | Access controls are validated and runtime infrastructure is provisioned through configuration management to enforce immutability                                   | [Terraform](https://www.terraform.io/), [Ansible](https://www.ansible.com/) |
| Deploying      | Automated patching keeps production dependencies current; chaos engineering tests resilience against induced failures                                              | -                                                                           |
| Operating      | Penetration testing and bug bounty programs surface production vulnerabilities; automated intrusion prevention systems mitigate threats in real time               | -                                                                           |
| Monitoring     | Centralized log aggregation generates alerts routed to operational channels (e.g., Slack, email)                                                                   | [Splunk](https://www.splunk.com/)                                           |

## A note on SecDevOps

The "SecDevOps" versus "DevSecOps" naming is unresolved terminology rather than a technical distinction; both describe distributing security responsibility across the development pipeline.

| Position  | Argument                                                                                                                                                                                                                                                                    |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SecDevOps | Every team member should hold security expertise, or a dedicated security team defines policies for engineers to follow, so security is considered at every step rather than as an afterthought; requires additional training for developers without a security background. |
| DevSecOps | Responsibility for security is shared across the pipeline regardless of individual job titles; what matters is adherence to automated testing and defined policies, not whether engineers are formally security professionals.                                              |

***
