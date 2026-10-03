# Infrastructure as Code (IaC)

## What is IaC?

Infrastructure as Code (IaC) manages application and technology stack setup through code rather than manual intervention, using a high-level descriptive language to eliminate repeated manual provisioning and teardown of infrastructure. This reduces risk, controls cost, and speeds response to new business needs or threats. In DevOps workflows, IaC infrastructure definitions are versioned in the same way as source code, allowing environment inconsistencies to be tracked and avoided across deployments.

## How is it deployed?

| Deployment Method | Trigger                                       | Mechanism                                                                              |
| ----------------- | --------------------------------------------- | -------------------------------------------------------------------------------------- |
| Push              | Event such as user input                      | A controlling server pushes configuration out to the target data center or destination |
| Pull              | Event such as a scheduled time or system boot | The target server pulls its own configuration                                          |

Executed IaC code defines a target end state; the deployment tool determines and applies only the changes needed to move the server from its current state to that target state.

## The advantages of IaC

| Benefit        | Description                                                                                                                               |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Cost           | Reusable code frees infrastructure engineers from repetitive work, and servers are not left running idle, reducing operating cost         |
| Speed          | A definition file can provision a data center in minutes without human interaction, versus days for a manual build                        |
| Risk           | Automation removes human error from provisioning; infrastructure state is documented in code rather than relying on architecture diagrams |
| Repetition     | Low barrier to entry lets infrastructure be rebuilt for new purposes in minutes                                                           |
| Change control | Version control on infrastructure code enables change tracking, auditing, and rollback                                                    |

These benefits extend server provisioning and configuration management beyond system administrators to developers, who can own the stack from bare-metal server configuration through application software.

## Immutable or mutable?

| Approach  | Behavior                                                                         | Trade-off                                                                                                                               |
| --------- | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| Mutable   | Infrastructure can be modified or updated after provisioning                     | Supports ad-hoc customization and rapid response to emerging issues, but complicates version tracking and undermines IaC's core benefit |
| Immutable | Infrastructure cannot be modified once running; changes require full replacement | Less flexible per instance, but practical and standard with cloud-native tooling                                                        |

## Issues with IaC

* Upfront planning and learning new deployment tooling requires additional time investment before deployment speed gains are realized.
* Configuration errors propagate quickly across the entire enterprise rather than remaining isolated.
* Manual post-deployment modification of individual servers creates drift between the code (source of truth) and actual infrastructure state.

***
