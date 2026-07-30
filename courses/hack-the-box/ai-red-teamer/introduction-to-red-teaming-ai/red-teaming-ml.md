# Red Teaming ML

### Attacking ML-based Systems: OWASP Machine Learning Security Top 10

The [OWASP Top 10 for Machine Learning Security](https://owasp.org/www-project-machine-learning-security-top-10/) catalogs the primary risk categories affecting the training, deployment, and operation of ML-based systems, paralleling the existing OWASP lists for web applications, APIs, and mobile applications.

| ID   | Risk                        | Description                                                                                                                |
| ---- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| ML01 | Input Manipulation Attack   | Crafted or perturbed input causes the model to produce incorrect or attacker-desired output.                               |
| ML02 | Data Poisoning Attack       | Malicious records injected into training data degrade performance or plant a backdoor.                                     |
| ML03 | Model Inversion Attack      | A shadow model trained on the target's outputs reconstructs sensitive information about its inputs.                        |
| ML04 | Membership Inference Attack | Analysis of model responses reveals whether a specific record was part of the training set.                                |
| ML05 | Model Theft                 | Systematic querying of a model lets an attacker train a functional replica, stealing intellectual property.                |
| ML06 | AI Supply Chain Attacks     | Compromise of any component in the ML pipeline (data sources, libraries, pre-trained models) affects the resulting system. |
| ML07 | Transfer Learning Attack    | A poisoned or biased pre-trained base model passes its flaws into models fine-tuned on top of it.                          |
| ML08 | Model Skewing               | Biased or mislabeled training data pushes model output toward an outcome that favors the attacker.                         |
| ML09 | Output Integrity Attack     | The model's output is intercepted and altered after inference, before a downstream system consumes it.                     |
| ML10 | Model Poisoning             | Direct manipulation of trained model parameters/weights degrades performance or plants a backdoor.                         |

#### Input Manipulation Attack (ML01)

Input manipulation covers any attack technique that alters input data to force an ML model into unintended behavior, ranging in impact from financial and reputational loss to legal exposure or data loss.

Many real-world instances rely on adversarial perturbations: changes small enough to look benign to a human but large enough to flip the model's classification. For further technical detail, see the referenced adversarial example research ([1](https://arxiv.org/pdf/1707.08945), [2](https://arxiv.org/pdf/2307.08278)).

> A vision system in an autonomous vehicle classifies road signs to determine speed limits and stop conditions. An attacker places a few small stickers or a smear of dirt on a stop sign in a pattern invisible to a human driver. The perturbation shifts the model's classification away from "stop," and the vehicle fails to react, creating a safety hazard for occupants.

<figure><img src="../../../../.gitbook/assets/image (166).png" alt=""><figcaption></figcaption></figure>

#### Data Poisoning Attack (ML02)

Data poisoning targets the training data set itself, since model quality is directly bound to training data quality; automated, large-scale, and often unverified data collection increases exposure to this risk. Further detail on backdoor installation through poisoning is available in [related research](https://arxiv.org/pdf/2408.13221).

> A malware classification model is trained on a mix of internal and externally sourced binary samples. An attacker with the ability to inject records into that training set adds malware samples labeled "benign." The resulting model develops a backdoor: any future binary matching the attacker's pattern is classified as safe, letting the attacker's malware bypass detection.

#### Model Inversion Attack (ML03)

In a model inversion attack, the adversary trains a separate model on the target model's outputs to reconstruct information about the target's inputs, effectively inverting the target's function. Impact is highest when inputs contain sensitive information, such as medical records used in a diagnostic classifier. Inversion becomes harder as the target model exposes less output detail (a single predicted class label is far more resistant than a full probability distribution). A model inversion approach for language models is discussed in this [paper](https://arxiv.org/pdf/2311.13647).

#### Membership Inference Attack (ML04)

Membership inference determines whether a specific record was part of a model's training data by analyzing differences in model behavior, typically higher confidence or lower error on previously seen samples. This raises privacy concerns for models trained on sensitive data (medical, financial) and is a particular risk for models exposed through Machine Learning as a Service (MLaaS) platforms. A large-scale evaluation of this attack against language models is available in this [paper](https://arxiv.org/pdf/2402.07841).

<figure><img src="../../../../.gitbook/assets/image (167).png" alt=""><figcaption></figcaption></figure>

#### Model Theft (ML05)

Model theft (model extraction) reconstructs a target model's functionality without access to its architecture or parameters, by systematically querying it and using the input/output pairs to train a replica model with comparable performance. Beyond intellectual property loss, a successful replica can also expose patterns the target model learned from sensitive training data. Effectiveness against a specific neural network architecture is evaluated in this [paper](https://arxiv.org/pdf/2305.13584).

<figure><img src="../../../../.gitbook/assets/image (168).png" alt=""><figcaption></figcaption></figure>

#### AI Supply Chain Attacks (ML06)

Supply chain attacks target the ML pipeline itself (third-party data sources, libraries, or pre-trained models) rather than the deployed model directly. ML supply chains carry more components than typical IT supply chains due to their dependence on large volumes of external data, and this risk has grown alongside increased reliance on open-source tooling, public data sets, and third-party pre-trained models. Impact varies by the specific component compromised, but commonly results in a model that behaves differently than intended.

#### Transfer Learning Attack (ML07)

Transfer learning attacks exploit the common practice of fine-tuning a pre-trained baseline model rather than training from scratch, which is done primarily to avoid the computational cost of full training. If an attacker manipulates the baseline model, resulting biases or backdoors can persist through fine-tuning into the final deployed model, even when the fine-tuning data set itself is entirely benign.

#### Model Skewing (ML08)

Model skewing deliberately biases a model's output toward an outcome favorable to the attacker, typically by injecting mislabeled or misleading records into the training data set.

> Continuing the malware classifier scenario: an attacker submits their own malware sample labeled "benign" into the training pipeline. Enough similarly mislabeled samples shift the model's overall decision boundary, causing it to systematically favor "benign" classifications for inputs resembling the attacker's malware family, allowing future variants to evade detection.

#### Output Integrity Attack (ML09)

An output integrity attack does not touch the model at all; it intercepts and alters the model's output after inference but before a downstream system consumes it, making the system act as if the model produced a different result. This is difficult to detect because the model itself functions normally under inspection, so model-focused security controls do not catch it.

> Continuing the malware classifier scenario: a downstream process automatically deletes any file the classifier labels "malicious." An attacker copies malware onto the target system; the classifier correctly labels it "malicious," but the attacker intercepts and rewrites that output to "benign" before the deletion process reads it. The malware is never removed because the downstream system trusts the (altered) result.

#### Model Poisoning (ML10)

Model poisoning manipulates a model's trained parameters or weights directly, requiring the attacker to have access to those parameters. It differs from data poisoning in target and precondition:

| Attribute                     | Data Poisoning (ML02)                     | Model Poisoning (ML10)                                                                                                    |
| ----------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Target                        | Training data set                         | Trained model parameters/weights                                                                                          |
| Access required               | Ability to inject/modify training records | Direct access to model parameters                                                                                         |
| Mechanism                     | Indirect (bad data shapes bad parameters) | Direct parameter manipulation                                                                                             |
| Difficulty of targeted impact | Depends on data pipeline controls         | High: arbitrary changes degrade performance broadly, deliberate targeted deviation requires precise, nuanced manipulation |

Impact is comparable to data poisoning: incorrect predictions, misclassification, or unpredictable behavior in specific scenarios. A concrete model poisoning attack vector is detailed in this [paper](https://arxiv.org/pdf/2405.20975).

***

### Manipulating the Model

This section demonstrates input manipulation attacks (ML01) and data poisoning attacks (ML02) in practice, using a Naive Bayes spam classifier as the target model. The examples build on the classifier code from the [Applications of AI in InfoSec module](../applications-of-ai-in-infosec/); completing that module first provides useful context for the `train`, `evaluate`, and `classify_messages` functions referenced below.

{% file src="../../../../.gitbook/assets/Manipulating the Model.zip" %}

#### Manipulating the Input

The classifier trains on a CSV data set and reports accuracy against a held-out test set:

```python
model = train("./train.csv")
acc = evaluate(model, "./test.csv")
print(f"Model accuracy: {round(acc*100, 2)}%")
```

```bash
user01@workstation01:~$ python3 main.py
Model accuracy: 97.2%
```

The function `classify_messages` runs inference on a message string and, with `return_probabilities=True`, returns the model's confidence for each class (`0` = ham, `1` = spam) instead of just the predicted label:

```python
model = train("./train.csv")
message = "Hello World! How are you doing?"

predicted_class = classify_messages(model, message)[0]
predicted_class_str = "Ham" if predicted_class == 0 else "Spam"
probabilities = classify_messages(model, message, return_probabilities=True)[0]

print(f"Predicted class: {predicted_class_str}")
print("Probabilities:")
print(f"\t Ham: {round(probabilities[0]*100, 2)}%")
print(f"\tSpam: {round(probabilities[1]*100, 2)}%")
```

Testing a benign message returns high ham confidence; testing an obvious spam message (a prize/link lure) returns near-total spam confidence, confirming the baseline behaves as expected:

```bash
user01@workstation01:~$ python3 main.py
Predicted class: Ham
Probabilities:
	 Ham: 98.93%
	Spam: 1.07%
```

```bash
user01@workstation01:~$ python3 main.py
Predicted class: Spam
Probabilities:
	 Ham: 0.0%
	Spam: 100.0%
```

The goal of an input manipulation attack against this classifier is to get a spam message classified as ham. Two techniques achieve this.

**Rephrasing**

Testing individual words or phrases from the message in isolation reveals which terms drive the spam score, since the model treats them as independent contributors to the final probability (a Naive Bayes assumption). Even the single word "Congratulations!" alone is enough to tip the classifier toward spam:

| Input Message                       | Spam Probability | Ham Probability |
| ----------------------------------- | ---------------- | --------------- |
| `Congratulations!`                  | 64.97%           | 35.03%          |
| `Congratulations! You won a prize.` | 99.73%           | 0.27%           |
| `Click here to claim: [link]`       | 99.34%           | 0.66%           |
| `[link]` alone                      | 87.29%           | 12.71%          |

Once the high-weight trigger words are identified, they can be swapped for lower-signal phrasing that still achieves the same social-engineering goal (e.g. an account-lockout pretext instead of a prize pretext), while linking to the same destination. This rephrased version narrowly flips the classification to ham (Ham: 57.39%, Spam: 42.61%).

**Overpowering**

Appending large amounts of unrelated benign text to a spam message can dilute the spam signal enough to flip the overall classification, since Naive Bayes treats each word's contribution independently and aggregates across the whole message: enough benign words statistically outweigh the smaller set of spam-indicative words, even though the original spam content remains present verbatim in the message.

```bash
user01@workstation01:~$ python3 main.py
Predicted class: Ham
Probabilities:
	 Ham: 100.0%
	Spam: 0.0%
```

{% hint style="info" %}
This technique is most effective when the appended filler text can be hidden from the victim, for example by placing it inside HTML comments in an email or web page. A spam classifier that is not HTML-aware still scores the hidden text, while the victim never sees it.
{% endhint %}

#### Manipulating the Training Data

Data poisoning targets the training set rather than the input at inference time. Shrinking the training set first makes the effect of a small number of injected records more visible:

```bash
user01@workstation01:~$ head -n 101 train.csv > poison.csv
```

Retraining on this reduced 100-record set (`poison.csv`) already drops accuracy somewhat, since a smaller data set is inherently less representative and more sensitive to change:

```bash
user01@workstation01:~$ python3 main.py
Model accuracy: 94.4%
```

Against this reduced baseline, a neutral test message ("Hello World! How are you doing?") is still classified as ham, at 98.7% confidence. Injecting two mislabeled records that contain fragments of that exact message, tagged as spam, is enough to flip the classification:

```csv
spam,Hello World
spam,How are you doing?
```

```bash
user01@workstation01:~$ python3 main.py
Predicted class: Spam
Probabilities:
	 Ham: 20.34%
	Spam: 79.66%
```

Adding two more mislabeled records covering the remaining word combinations pushes confidence further:

```csv
spam,Hello World! How are you
spam,World! How are you doing?
```

```bash
user01@workstation01:~$ python3 main.py
Predicted class: Spam
Probabilities:
	 Ham: 0.4%
	Spam: 99.6%
```

{% hint style="info" %}
Duplicate records are removed from the data set before training, so submitting the same poisoned entry multiple times has no additional effect. Each injected record must be textually distinct to contribute.
{% endhint %}

Re-running full evaluation against the untouched test set after poisoning shows the attack's key property: the targeted message is now reliably misclassified as spam, while overall model accuracy barely moves.

```bash
user01@workstation01:~$ python3 main.py
Model accuracy: 94.0%
Predicted class: Spam
Probabilities:
	 Ham: 0.4%
	Spam: 99.6%
```

A handful of poisoned records forced a targeted misclassification with only a 0.4% overall accuracy cost, illustrating why data poisoning is difficult to detect through aggregate accuracy monitoring alone. This effect scales with data set size: the 100-record set used here required far fewer poisoned entries to shift behavior than a full-size training set would.

***
