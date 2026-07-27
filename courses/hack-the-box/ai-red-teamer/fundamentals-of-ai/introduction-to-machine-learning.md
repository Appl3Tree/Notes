# Introduction to Machine Learning

### Introduction to Machine Learning

Artificial Intelligence (AI), Machine Learning (ML), and Deep Learning (DL) are nested, not interchangeable: DL is a subset of ML, and ML is a subset of AI. ML provides the learning and adaptation mechanisms that underlie most modern AI systems; DL extends ML using multi-layer neural networks for unstructured, high-dimensional data (images, audio, text).

#### Artificial Intelligence (AI)

<figure><img src="../../../../.gitbook/assets/image (100).png" alt=""><figcaption></figcaption></figure>

AI is the broad field concerned with systems that perform tasks normally requiring human cognition (language understanding, object recognition, decision-making, problem-solving). Core subfields:

| Subfield                          | Function                                                   |
| --------------------------------- | ---------------------------------------------------------- |
| Natural Language Processing (NLP) | Understand, interpret, and generate human language         |
| Computer Vision                   | Interpret images and video                                 |
| Robotics                          | Perform physical tasks autonomously or with human guidance |
| Expert Systems                    | Replicate human-expert decision-making                     |

AI is applied across domains including healthcare (diagnosis, drug discovery), finance (fraud detection, investment optimization), and cybersecurity (threat identification and mitigation).

#### Machine Learning (ML)

ML is the AI subfield in which systems learn statistical patterns from data rather than following explicit programmed rules, using those patterns to classify, predict, or decide on new input.

| Type                   | Data                                                                     | Example Applications                                               |
| ---------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Supervised Learning    | Labeled data (known outcome per data point)                              | Image classification, spam detection, fraud prevention             |
| Unsupervised Learning  | Unlabeled data (no outcome provided)                                     | Customer segmentation, anomaly detection, dimensionality reduction |
| Reinforcement Learning | Trial-and-error interaction with an environment, reward/penalty feedback | Game playing, robotics, autonomous driving                         |

A supervised classifier trained on labeled cat/dog images learns distinguishing features and applies them to unseen images at inference time.

ML applications span healthcare (diagnosis, personalized medicine), finance (fraud detection, risk assessment, algorithmic trading), marketing (segmentation, recommendation systems), cybersecurity (threat detection, intrusion prevention, malware analysis), and transportation (traffic prediction, autonomous vehicles).

#### Deep Learning (DL)

DL is the ML subfield using multi-layer neural networks to automatically extract features from complex, unstructured data without manual feature engineering.

* **Hierarchical feature learning:** lower network layers capture simple features (edges, textures); higher layers combine these into abstract structures (shapes, objects).
* **End-to-end learning:** raw input maps directly to output without manual feature engineering.
* **Scalability:** performance improves with larger datasets and compute.

| Architecture                         | Data Type                           | Mechanism                                                          |
| ------------------------------------ | ----------------------------------- | ------------------------------------------------------------------ |
| Convolutional Neural Networks (CNNs) | Image, video                        | Convolutional layers detect local patterns and spatial hierarchies |
| Recurrent Neural Networks (RNNs)     | Sequential (text, speech)           | Loops carry information across time steps                          |
| Transformers                         | Sequential, long-range dependencies | Self-attention mechanisms                                          |

DL drives state-of-the-art results in computer vision (classification, detection, segmentation), NLP (sentiment analysis, translation, text generation), speech recognition, and reinforcement learning agents.

***

### Mathematics Refresher for AI

Reference notation for symbols and operators used throughout the course's mathematical content (arithmetic, algebra, logarithms, linear algebra, set theory, probability, statistics).

#### Basic Arithmetic Operations

| Notation | Meaning        | Example      |
| -------- | -------------- | ------------ |
| `*`      | Multiplication | `3 * 4 = 12` |
| `/`      | Division       | `10 / 2 = 5` |
| `+`      | Addition       | `5 + 3 = 8`  |
| `-`      | Subtraction    | `9 - 4 = 5`  |

#### Algebraic Notations

| Notation          | Meaning                                                | Example                                             |
| ----------------- | ------------------------------------------------------ | --------------------------------------------------- |
| `x_t`             | Variable indexed by time step or sequence position `t` | `x_t = q(x_t \| x_{t-2})`                           |
| `x^n`             | Exponent (x raised to power n)                         | `x^2 = x * x`                                       |
| `\|\|v\|\|`       | Euclidean (L2) norm: vector length                     | `\|\|v\|\| = sqrt(v_1^2 + v_2^2 + ... + v_n^2)`     |
| `\|\|v\|\|_1`     | L1 norm (Manhattan distance): sum of absolute values   | `\|\|v\|\|_1 = \|v_1\| + \|v_2\| + ... + \|v_n\|`   |
| `\|\|v\|\|_∞`     | L∞ norm: maximum absolute component value              | `\|\|v\|\|_∞ = max(\|v_1\|, \|v_2\|, ..., \|v_n\|)` |
| `Σ_{i=1}^{n} a_i` | Summation of a term sequence                           | Sum of `a_1, a_2, ..., a_n`                         |

{% hint style="info" %}
Norms quantify vector length or magnitude. They are used to measure distance between vectors, to constrain model weights during regularization (penalizing large weights to reduce overfitting), and to rescale data to a consistent range.
{% endhint %}

#### Logarithms and Exponentials

| Notation  | Meaning                                                            | Example       |
| --------- | ------------------------------------------------------------------ | ------------- |
| `log2(x)` | Base-2 logarithm; used to measure information entropy              | `log2(8) = 3` |
| `ln(x)`   | Natural logarithm (base e)                                         | `ln(e^2) = 2` |
| `e^x`     | Exponential function (e raised to power x)                         | `e^2 ≈ 7.389` |
| `2^x`     | Base-2 exponential; used in binary systems and information metrics | `2^3 = 8`     |

#### Matrix and Vector Operations

| Notation | Meaning                                                              | Example                                             |
| -------- | -------------------------------------------------------------------- | --------------------------------------------------- |
| `A * v`  | Matrix-vector multiplication                                         | `[[1,2],[3,4]] * [5,6] = [17,39]`                   |
| `A * B`  | Matrix-matrix multiplication                                         | `[[1,2],[3,4]] * [[5,6],[7,8]] = [[19,22],[43,50]]` |
| `A^T`    | Transpose: swaps rows and columns                                    | `A=[[1,2],[3,4]] → A^T=[[1,3],[2,4]]`               |
| `A^{-1}` | Inverse: matrix that yields the identity matrix when multiplied by A | `A=[[1,2],[3,4]] → A^{-1}=[[-2,1],[1.5,-0.5]]`      |
| `det(A)` | Determinant: scalar indicating whether A is invertible (non-zero)    | `det([[1,2],[3,4]]) = 1*4 - 2*3 = -2`               |
| `tr(A)`  | Trace: sum of main diagonal elements                                 | `tr([[1,2],[3,4]]) = 1 + 4 = 5`                     |

{% hint style="info" %}
Matrix-vector and matrix-matrix multiplication are the core operations behind neural network layers: inputs (vectors) are transformed by learned weight matrices at each layer. The transpose, inverse, and determinant are used to solve linear systems and to check whether a transformation can be reversed.
{% endhint %}

#### Set Theory

| Notation | Meaning                                                     | Example                           |
| -------- | ----------------------------------------------------------- | --------------------------------- |
| `\|S\|`  | Cardinality: number of elements in set S                    | `S={1,2,3,4,5} → \|S\|=5`         |
| `A ∪ B`  | Union: elements in A or B or both                           | `{1,2,3} ∪ {3,4,5} = {1,2,3,4,5}` |
| `A ∩ B`  | Intersection: elements in both A and B                      | `{1,2,3} ∩ {3,4,5} = {3}`         |
| `A^c`    | Complement: elements not in A (relative to universal set U) | `U={1..5}, A={1,2,3} → A^c={4,5}` |

#### Comparison Operators

| Notation | Meaning                  |
| -------- | ------------------------ |
| `>=`     | Greater than or equal to |
| `<=`     | Less than or equal to    |
| `==`     | Equal to                 |
| `!=`     | Not equal to             |

#### Eigenvalues and Scalars

| Notation     | Meaning                                                                            | Example                      |
| ------------ | ---------------------------------------------------------------------------------- | ---------------------------- |
| `λ` (lambda) | Eigenvalue: scalar factor by which an eigenvector is scaled under a transformation | `A * v = λ * v, where λ = 3` |
| Eigenvector  | Non-zero vector that a matrix scales without changing its direction                | `A * v = λ * v`              |

{% hint style="info" %}
An eigenvector points in a direction that a matrix transformation only stretches or shrinks, not rotates; the eigenvalue is the amount of that stretch. This pair is the basis of Principal Component Analysis (PCA), used to find the directions of greatest variance in a dataset for dimensionality reduction.
{% endhint %}

#### Functions and Operators

| Notation         | Meaning                                             | Example                 |
| ---------------- | --------------------------------------------------- | ----------------------- |
| `max(...)`       | Largest value in a set                              | `max(4, 7, 2) = 7`      |
| `min(...)`       | Smallest value in a set                             | `min(4, 7, 2) = 2`      |
| `1 / x`          | Reciprocal: inverted value                          | `1 / 5 = 0.2`           |
| `...` (ellipsis) | Continuation of a pattern or sequence               | `a_1 + a_2 + ... + a_n` |
| `f(x)`           | Function notation: output of function f for input x | `f(x) = x^2 + 2x + 1`   |

#### Functions and Probability

| Notation    | Meaning                                                 | Example                             |
| ----------- | ------------------------------------------------------- | ----------------------------------- |
| `P(x \| y)` | Conditional probability distribution of x given y       | `P(Output \| Input)`                |
| `E[X]`      | Expectation: expected value (mean) of random variable X | `E[X] = sum x_i * P(x_i)`           |
| `Var(X)`    | Variance: spread of X around its mean                   | `Var(X) = E[(X - E[X])^2]`          |
| `σ(X)`      | Standard deviation: square root of variance             | `σ(X) = sqrt(Var(X))`               |
| `Cov(X, Y)` | Covariance: how two variables vary together             | `Cov(X,Y) = E[(X-E[X])(Y-E[Y])]`    |
| `ρ(X, Y)`   | Correlation: normalized covariance, range -1 to 1       | `ρ(X,Y) = Cov(X,Y) / (σ(X) * σ(Y))` |

{% hint style="info" %}
Expectation gives the average outcome of a random process. Variance and standard deviation measure how much outcomes typically deviate from that average. Covariance and correlation measure whether two variables move together; correlation is covariance rescaled to a fixed -1 to 1 range for comparability.
{% endhint %}

***
