# Introduction to Red Teaming ML-based Systems

### Introduction to Red Teaming ML-based Systems

Security assessments of machine learning (ML) based systems require understanding how their components interact, since these interconnected pieces create additional room for vulnerabilities beyond what traditional IT security assessments cover.

#### What is Red Teaming?

IT security assessments generally fall into three categories: Vulnerability Assessment, Penetration Test, and Red Team Assessment. Each differs in scope, method, and objective.

| Assessment Type          | Scope                                                             | Method                                                                                                                           | Goal                                                                                                                               | Duration               |
| ------------------------ | ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| Vulnerability Assessment | Broad, automated scan of infrastructure                           | Automated scanning (e.g. [Nessus](https://www.tenable.com/products/nessus), [OpenVAS](https://www.openvas.org)), no exploitation | Identify, catalog, and prioritize known vulnerabilities                                                                            | Short, often recurring |
| Penetration Test         | Defined, isolated scope (network segment, application, or system) | Combination of automated tools and manual testing                                                                                | Determine whether vulnerabilities exist, whether they are exploitable, and to what extent                                          | Focused, time-bound    |
| Red Team Assessment      | Broad, includes personnel and process alongside technical systems | Adversarial simulation of tactics, techniques, and procedures (TTPs): social engineering, phishing, physical intrusion           | Achieve specific objectives (e.g. access to sensitive data or critical systems) while evading detection by the defensive blue team | Weeks to months        |

<figure><img src="../../../../.gitbook/assets/image (165).png" alt=""><figcaption></figcaption></figure>

Scope and depth increase moving down the table: Vulnerability Assessment is the broadest and shallowest (automated, no exploitation), Penetration Test narrows scope but adds exploitation, and Red Team Assessment is the most adversarial and full-scope, including people and process.

#### Red Teaming ML-based Systems

ML-based systems introduce risks that traditional assessments do not fully cover, since their behavior depends on large data sets, statistical inference, and complex model architectures rather than deterministic code paths alone.

* Red team assessments are generally preferred over penetration tests for ML-based systems because many relevant attack techniques require more time to develop and execute than a standard penetration test window allows.
* ML-based systems consist of multiple interacting components (data pipelines, training infrastructure, model serving, inference APIs), and vulnerabilities frequently arise at the points where these components interact rather than within a single component.
* Scoping a penetration test narrowly around one component risks excluding these interaction points entirely, which can leave real vulnerabilities undetected.

***
