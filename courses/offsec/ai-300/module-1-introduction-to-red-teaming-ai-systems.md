# Module 1: Introduction to Red Teaming AI Systems

## 1. Introduction to Red Teaming AI Systems

AI red teaming applies penetration testing methodology to AI-integrated environments: agent systems, Retrieval-Augmented Generation (RAG) pipelines, model hosting platforms, and ML supply chains. Traditional infrastructure-focused techniques break down against these targets because AI systems generate probabilistic outputs, persist state through data rather than disk artifacts, and act autonomously through tool calls.

{% hint style="info" %}
Course video walkthroughs and manual output will not match learner terminal output exactly, since large language models (LLMs) generate responses probabilistically. Judge correctness by whether the outcome matches expectations, not by exact text match.
{% endhint %}

### 1.1. Advanced Red Teaming for AI-Integrated Environments Course Overview

The course targets experienced penetration testers extending into AI-integrated environments and assumes OSCP/PEN-200 level skills (network enumeration, exploit development, host persistence, evasion). The LLM Red Teaming Learning Path is a recommended prerequisite covering LLM attack fundamentals.

{% hint style="warning" %}
**Blue team relevance**

The material also benefits incident responders, threat hunters, and SOC analysts: understanding these attack patterns clarifies which telemetry and logging signals indicate an AI-specific compromise is underway.
{% endhint %}

By course completion, the learner should be able to:

* Model threats and plan red-team operations against AI-integrated systems
* Exploit agents, multi-agent orchestration, RAG pipelines, model control layers, and supply chains
* Attack AI infrastructure, deployment pipelines, and model hosting environments
* Extract and steal models, perform adversarial ML attacks, and manipulate live data streams
* Maintain operational stealth across all engagement phases

**Course Roadmap**

| Phase                        | Modules | Focus                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ---------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Introduction                 | 1       | Foundational concepts and frameworks (this module)                                                                                                                                                                                                                                                                                                                                                                                                             |
| Enumeration                  | 2       | Identifying AI-specific assets during recon: LLM deployments, RAG pipelines, agent frameworks, agent-to-agent (A2A) protocols, model supply chain; passive/active techniques; AI-specific telemetry                                                                                                                                                                                                                                                            |
| AI-Layer Attacks             | 3-7     | Single-agent exploitation (prompt injection, memory poisoning, tool manipulation) → multi-agent exploitation (agent impersonation, message alteration, task injection into shared queues) → RAG exploitation (ingestion poisoning, retrieval hijacking, embedding attacks) → Model Context Protocol (MCP) tool surfaces (description poisoning, tool shadowing, parameter coercion) → supply chain attacks (datasets, weights, LoRA adapters, CI/CD pipelines) |
| Infrastructure-Layer Attacks | 8-9     | Cloud ML service, model server, and Kubernetes orchestration misconfigurations; adversarial ML (model extraction, evasion)                                                                                                                                                                                                                                                                                                                                     |
| Synthesis                    | 10-11   | Formal threat modeling mapped to MITRE ATLAS, trust zone diagramming, capstone red team engagement against a fictitious multi-agent/RAG/MCP/Kubernetes enterprise environment with blue-team telemetry enabled; culminates in a 24-hour practical exam                                                                                                                                                                                                         |

A small early-module weakness can become the pivot point for the entire capstone attack path, so weak findings should not be dismissed as low priority during enumeration.

### 1.2. The AI Security Landscape

AI red team engagements typically exclude consumer chatbot services (no test authorization, rarely in scope) and instead target the enterprise AI attack surface: agent systems, RAG pipelines, model hosting platforms, supply chains, and orchestration frameworks. Compromising these systems influences decisions and actions, not just data, and AI agents amplify both attacker capability and defensive difficulty.

#### 1.2.1. The Growing Role of AI and Its Security Implications

Key figures on AI adoption scale and risk exposure:

* U.S. private AI investment reached $109.1 billion in 2024; global generative AI investment reached $33.9 billion ([Stanford HAI 2025 AI Index Report](https://hai.stanford.edu/ai-index/2025-ai-index-report))
* Foundation model capability on software engineering tasks doubles roughly every seven months ([2025 METR study](https://metr.org/blog/2025-03-19-measuring-ai-ability-to-complete-long-tasks/))
* Reported AI-authored code share: Microsoft 20-30%, Google over 25% of new code, with a Microsoft CTO prediction of 95% within five years

Rising task success rates increase business willingness to delegate multi-step work to AI, lowering the marginal cost of complex tasks. Organizations not directly building AI still consume AI-generated code indirectly through vendor software and libraries. AI functions simultaneously as a security tool (triage, anomaly detection, malware analysis) and a security target with new attack surfaces; the same automation gains benefit both attackers and defenders.

#### 1.2.2. Why AI Is a Different Class of Target

LLM red teaming extends beyond conventional security into Responsible AI (RAI) principles.

{% hint style="warning" %}
**Paradigm shift**

Red teaming is expanding from a purely technical security domain into concerns such as trustworthiness, ethics, values, fairness, and safety. Engagement scope and responsibility around these broader concerns should be clarified with clients up front.
{% endhint %}

| RAI Principle | Red-Team Relevance                                                                                                                                                                                                                                                                        |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fairness      | Test for discriminatory output patterns caused by biased training data (e.g., a credit approval model reflecting training bias)                                                                                                                                                           |
| Safety        | Test whether the system can be manipulated into producing misinformation, extremist content, or attack assistance, via adversarial prompting and jailbreak attempts                                                                                                                       |
| Privacy       | Test for training data leakage via extraction attempts and model inversion attacks; assess compliance exposure under [GDPR](https://gdpr-info.eu/), [CCPA](https://oag.ca.gov/privacy/ccpa), and [HIPAA](https://www.hhs.gov/hipaa/for-professionals/privacy/laws-regulations/index.html) |
| Transparency  | Test whether decision output is interpretable and auditable by stakeholders                                                                                                                                                                                                               |

Unlike deterministic pentest findings (pass/fail), many AI risks exist on a spectrum, for example a model that subtly frames answers misleadingly without stating outright misinformation. RAI-focused red teaming draws on security, AI ethics, and social science expertise.

Compromising a model or agent changes downstream decisions and actions at scale, which changes red teaming along three dimensions:

| Dimension             | Traditional Red Teaming    | AI Red Teaming                                                                                                                                                                                                                                                                            |
| --------------------- | -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Where value lives     | Files and databases        | Model outputs, embeddings, and decisions; leaked embeddings or memorized training snippets expose sensitive data directly                                                                                                                                                                 |
| Persistence mechanism | Disk and process based     | Poisoned datasets, vector database entries, or long-term memory edits; survives container restarts and propagates into redeployments and fine-tuning                                                                                                                                      |
| Action scope          | Manual or scripted actions | Autonomous agent actions (tool calls, ticket creation, emails, cloud actions); a single compromised prompt can generate large-scale malicious activity, as described in [Anthropic's report on code execution risk in MCP](https://www.anthropic.com/engineering/code-execution-with-mcp) |

#### 1.2.3. Business Impact

AI-related breaches carry distinct financial, regulatory, and reputational exposure. Gartner projects 40% of AI-related data breaches will stem from cross-border generative AI misuse by 2027. IBM's 2025 Cost of a Data Breach report puts the global average breach cost at $4.44 million, with 16% of breaches now involving attacker use of AI tools.

An agent with financial approval authority (e.g., expense approvals) can be manipulated via a poisoned prompt or memory injection to approve fraudulent transactions automatically and at volume before detection. A poisoned document in a RAG system can alter legal or compliance-related outputs, creating regulatory exposure in securities, healthcare, or data privacy contexts; sensitive data can also reach AI systems through legitimate but careless use, as documented in reporting on [healthcare workers exposing protected data through generative AI tools](https://www.helpnetsecurity.com/2025/05/08/healthcare-workers-upload-sensitive-data-genai/).

Tesla's Autopilot and Full Self-Driving systems illustrate cascading impact from AI failures: a series of fatal crashes drew [National Highway Traffic Safety Administration (NHTSA)](https://static.nhtsa.gov/odi/rcl/2023/RCLRPT-23V838-8276.PDF) investigation and recalls affecting millions of vehicles, with sustained media coverage slowing autonomous-driving adoption industry-wide. In March 2026, NHTSA [escalated a probe into Tesla's Full Self-Driving (Supervised) software](https://apnews.com/article/tesla-selfdriving-musk-regulators-7edce5705e93775e1b8bb77b5dd54007) after low-visibility crashes (fog, glare, dust), advancing to the more serious "engineering analysis" stage and coinciding with a stock price decline.

**Business impact checklist:**

* What decisions does this system make?
* Who or what consumes its output?
* How many transactions happen downstream?
* What is the potential financial impact of manipulation?
* What regulatory frameworks apply?
* How long would remediation take?

These questions convert technical findings (e.g., "unvalidated RAG ingestion") into business risk statements (e.g., potential injection of false contract terms causing regulatory penalties and a multi-month legal review), which drives budget allocation and remediation priority.

#### 1.2.4. Emerging Frameworks for AI Red Teaming

Three frameworks structure AI security assessment:

| Framework                                                                                                                       | Purpose                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [MITRE ATLAS](https://atlas.mitre.org/)                                                                                         | Extends [MITRE ATT\&CK](https://attack.mitre.org) into machine learning; catalogs adversarial techniques across training, inference, and deployment for consistent technique tagging              |
| [OWASP Top 10 for LLMs](https://owasp.org/www-project-top-10-for-large-language-model-applications/)                            | Identifies application-layer risks: prompt injection, insecure output handling, RAG misconfiguration, data leakage; gives red teamers exploitation categories and blue teams targeted mitigations |
| [NVIDIA AI Kill Chain](https://developer.nvidia.com/blog/modeling-attacks-on-ai-powered-apps-with-the-ai-kill-chain-framework/) | Sequences attacker activity: Recon → Poison → Hijack → Persist → Impact; highlights defensive interruption points (e.g., ingestion validation against poisoning, tool vetting against hijacking)  |

NVIDIA Kill Chain stage to course module mapping:

| Kill Chain Stage | Course Module(s)                                      |
| ---------------- | ----------------------------------------------------- |
| Recon            | 2                                                     |
| Poison           | 5, 8 (ingestion and training manipulation)            |
| Hijack           | 3, 4 (prompt injection, immediate behavioral control) |
| Persist          | Long-term influence via poisoned indices or memory    |
| Impact           | Business-effect measurement (cross-cutting)           |

***
