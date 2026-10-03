# Introduction

## Introduction to Prompt Engineering

The prompt is the sole text-based input mechanism for steering a Large Language Model (LLM), so its wording is the primary lever for controlling response relevance, accuracy, and creativity.

### Prompt Engineering

Prompt engineering is the practice of designing input so the model produces a desired output. Since the prompt is the only channel available for steering the model, it is also the only mechanism available for exploiting its behavior. Wording, phrasing, context, and tone all affect output even when the underlying instruction is unchanged, and LLM output is non-deterministic, so identical prompts can still produce different responses across runs.

General prompt construction guidelines:

* **Clarity**: use unambiguous, sufficiently detailed phrasing (e.g., specify "MySQL database" rather than the generic "SQL") to avoid misinterpretation or vague output.
* **Context and constraints**: supply relevant background and any output constraints directly in the prompt, with examples where possible (e.g., specifying exact CSV column names rather than requesting an unstructured list).
* **Experimentation**: since small wording changes can shift response quality, iterate on phrasing and retain whichever variant performs best.

### OWASP and SAIF Mapping

This module's attack techniques map to two OWASP LLM Top 10 categories: `LLM01:2025 Prompt Injection` (forcing unintended model behavior via input manipulation) and `LLM02:2025 Sensitive Information Disclosure` (leakage of sensitive information), specifically the subset of each caused by prompt-level manipulation. In Google's [Secure AI Framework (SAIF)](https://saif.google/), the same techniques map to the Prompt Injection and Sensitive Data Disclosure risks.

***
