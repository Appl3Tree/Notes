# Secrets Management

## Introduction

Proving identity for secure communication between humans, machines, and applications relies on cryptography, but leaves the practical problem of storing and retrieving sensitive material quickly and safely. Poor implementation can prevent legitimate access or expose systems to compromise.

## What are secrets?

Secrets are sensitive information that must remain private and are used primarily for authentication. Examples include:

* **Passwords** – prove ownership of an account
* **Tokens** – temporary credentials for service access
* **Keys** – cryptographic material such as SSH keys
* **Certificates** – private material that attests identity

These credentials authenticate humans, services, or applications and are therefore high-value targets. Storage must balance security with timely accessibility; applications often cannot tolerate significant authentication delay.

Protection effort should match the value of the data. A high-value root credential warrants stronger controls than a low-value read-only account. For a short-lived proof of concept, full secrets-management tooling may not be cost-effective.

{% hint style="warning" %}
Hardcoding secrets is rarely appropriate in production. Apply a secure-by-design approach and evaluate context, risk, and data value for every decision.
{% endhint %}

## Challenges

Secrets management requires balancing security against accessibility. The most secure system is often the least usable.

Machines and services must authenticate autonomously (for example, an application retrieving data from a database or a repository via short-lived API tokens). Hardcoding tokens is neither viable nor recommended; a reliable mechanism to fetch credentials on demand is required.

An asset inventory is a prerequisite. Without knowing where secrets exist and what they protect, effective control is impossible. Key questions include:

* How many secrets exist across the organization?
* How many SSH keys exist and how many are actively used?
* Are passwords hardcoded in applications?
* Can secrets be updated or disabled?
* Which secrets are bound to individuals, and what happens when those individuals leave?
* How quickly can a compromised secret be revoked?

Scattered secrets increase risk exposure and create scalability problems. Hardcoded credentials raise the likelihood of password guessing ([OWASP](https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password)). Without centralized management, continuous improvement and DevSecOps automation can introduce new weaknesses because the automation tools themselves require authentication.

## Centralized secret stores

Storing all secrets in a single, well-secured location is generally more secure than distributing them. A centralized store reduces exposure and supplies enabling services that let environments scale safely.

Benefits include:

* Dynamic, short-lived credentials that limit brute-force windows
* Strong encryption of the store itself
* Tracking of requestors for visibility and accountability
* Rotation and rapid revocation to contain breaches
* Comprehensive auditing of who accessed what and when

Password managers illustrate the pattern for human users: they generate complex passwords and support strong primary authentication plus multifactor authentication across web, mobile, and browser interfaces.

[HashiCorp Vault](https://www.vaultproject.io/) is designed as a credential store for applications and services rather than a human password manager. It additionally provides dynamic credentials, public-key infrastructure as a service, encryption as a service, and can act as an identity provider.

Centralized tooling removes the need to implement encryption, key-length checks, or algorithm validation inside every application. Adoption requires initial development work and a process/people change; training and leadership support are typically needed. Good tooling remains platform-agnostic, avoids proprietary lock-in formats, supports data export, and enforces access controls so that not every principal can reach every secret.
