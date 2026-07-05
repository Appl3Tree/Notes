# Module 1: Introduction to Red Teaming AI Systems

## Introduction to Machine Learning

### Introduction to Machine Learning

Artificial Intelligence (AI), Machine Learning (ML), and Deep Learning (DL) are nested, not interchangeable: DL is a subset of ML, and ML is a subset of AI. ML provides the learning and adaptation mechanisms that underlie most modern AI systems; DL extends ML using multi-layer neural networks for unstructured, high-dimensional data (images, audio, text).

#### Artificial Intelligence (AI)

<figure><img src="../../../.gitbook/assets/image (100).png" alt=""><figcaption></figcaption></figure>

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

## Supervised Learning Algorithms

### Supervised Learning Algorithms

Supervised learning trains a model on data points that each carry a known label, learning a mapping from input features to output labels that generalizes to new, unlabeled instances.

#### Problem Types

| Type           | Predicts          | Example                                                              |
| -------------- | ----------------- | -------------------------------------------------------------------- |
| Classification | Categorical label | Spam/not-spam email filtering, image classification (cat, dog, bird) |
| Regression     | Continuous value  | House price estimation, stock price forecasting                      |

#### Core Concepts

<table data-search="false"><thead><tr><th>Term</th><th>Definition</th></tr></thead><tbody><tr><td>Training data</td><td>Labeled dataset (features + known outputs) used to fit the model; its quality and volume directly affect model accuracy and generalization</td></tr><tr><td>Features</td><td>Measurable input variables the model uses to learn (e.g., for house pricing: size, bedroom count, location, age)</td></tr><tr><td>Labels</td><td>The known target output associated with each training data point (e.g., the actual house price)</td></tr><tr><td>Model</td><td>The learned function mapping features to a predicted label</td></tr><tr><td>Training</td><td>The process of adjusting model parameters to minimize the gap between predictions and actual labels</td></tr><tr><td>Prediction</td><td>Applying a trained model to new input to produce an actionable output (a classification or forecast)</td></tr><tr><td>Inference</td><td>The broader use of a trained model to extract insight, estimate parameters, or explain relationships between variables, not just produce an output; prediction is one specific application of inference</td></tr><tr><td>Generalization</td><td>A model's ability to perform accurately on unseen data, not just training data</td></tr><tr><td>Overfitting</td><td>The model fits training data too closely, including noise, and performs poorly on new data</td></tr><tr><td>Underfitting</td><td>The model is too simple to capture underlying patterns, performing poorly on both training and new data</td></tr><tr><td>Cross-validation</td><td>Splitting data into folds, training on some and validating on others across multiple combinations, to produce a more reliable estimate of generalization and reduce overfitting risk</td></tr></tbody></table>

#### Evaluation Metrics

| Metric    | Definition                                                   |
| --------- | ------------------------------------------------------------ |
| Accuracy  | Proportion of all predictions that are correct               |
| Precision | Proportion of positive predictions that are actually correct |
| Recall    | Proportion of actual positive instances correctly identified |
| F1-score  | Harmonic mean of precision and recall                        |

#### Regularization

Regularization adds a penalty term to the loss function during training to discourage overly complex models and reduce overfitting.

| Technique         | Penalty                                  |
| ----------------- | ---------------------------------------- |
| L1 regularization | Absolute value of coefficient magnitudes |
| L2 regularization | Square of coefficient magnitudes         |

***

### Linear Regression

<figure><img src="../../../.gitbook/assets/image (101).png" alt=""><figcaption></figcaption></figure>

Linear regression is a supervised learning algorithm for predicting a continuous target variable by fitting a linear equation between the target and one or more predictor variables. The algorithm selects the line whose predictions minimize the total squared error against the training data.

#### Regression vs. Classification

Regression predicts a continuous value (house price, temperature, visitor count) rather than a categorical label, which is what classification produces (spam/not spam). Linear regression is one specific form of regression that assumes the predictor-target relationship is linear (fits a straight line rather than a curve).

#### Simple Linear Regression

One predictor variable, one target variable:

```python
y = mx + c
```

| Symbol | Meaning                                         |
| ------ | ----------------------------------------------- |
| `y`    | Predicted target value                          |
| `x`    | Predictor variable                              |
| `m`    | Slope: rate of change in y per unit change in x |
| `c`    | Y-intercept: value of y when x = 0              |

{% hint style="info" %}
The equation describes a straight line. Fitting the model means searching for the slope and intercept values that make the line pass as close as possible to all the training data points. `Ordinary Least Squares` (OLS) is the standard method used to find those values.
{% endhint %}

Optimal values for `m` and `c` are typically found using [Ordinary Least Squares](https://en.wikipedia.org/wiki/Ordinary_least_squares) (OLS), which minimizes the sum of squared prediction errors.

#### Multiple Linear Regression

Multiple predictor variables extend the equation:

```python
y = b0 + b1x1 + b2x2 + ... + bnxn
```

| Symbol    | Meaning                                                                   |
| --------- | ------------------------------------------------------------------------- |
| `y`       | Predicted target value                                                    |
| `x1...xn` | Predictor variables                                                       |
| `b0`      | Y-intercept                                                               |
| `b1...bn` | Coefficients: relationship strength between each predictor and the target |

#### Ordinary Least Squares (OLS)

<figure><img src="../../../.gitbook/assets/image (102).png" alt=""><figcaption></figcaption></figure>

OLS estimates the coefficients that minimize the gap between predicted and actual values.

{% hint style="info" %}
For each data point, OLS measures how far the model's prediction is from the real value (the residual), then squares that gap so large errors count more and negative/positive errors don't cancel out. Summing the squared gaps across all data points gives one overall error score. The algorithm searches for the coefficient values that make this total score as small as possible.
{% endhint %}

1. **Calculate residuals:** for each data point, find the difference between the actual `y` value and the model's predicted `y` value.
2. **Square the residuals:** squaring removes negative signs and penalizes larger errors more heavily.
3. **Sum the squared residuals:** produces the Residual Sum of Squares (RSS), a single measure of total model error.
4. **Minimize RSS:** the algorithm adjusts coefficients to find the values that produce the smallest possible RSS.

#### Assumptions of Linear Regression

| Assumption       | Requirement                                                                                          |
| ---------------- | ---------------------------------------------------------------------------------------------------- |
| Linearity        | A linear relationship exists between predictor and target variables                                  |
| Independence     | Observations in the dataset are independent of each other                                            |
| Homoscedasticity | Error variance is constant across all predictor value ranges (residual spread stays roughly uniform) |
| Normality        | Errors are normally distributed (required for valid inference on model coefficients)                 |

Violating these assumptions can produce inaccurate or misleading predictions; verify them before trusting the model's output.

***

### Logistic Regression

<figure><img src="../../../.gitbook/assets/image (103).png" alt=""><figcaption></figcaption></figure>

Logistic regression is a supervised learning algorithm used for binary classification, predicting a categorical outcome with two possible values (0/1, true/false) rather than a continuous value. It models the probability that an input belongs to the positive class using a sigmoid function.

#### Classification vs. Regression

| Task Type      | Predicts          | Example                                                                   |
| -------------- | ----------------- | ------------------------------------------------------------------------- |
| Regression     | Continuous value  | House price, temperature                                                  |
| Classification | Discrete category | Spam or not spam, disease present or absent, fraudulent or not fraudulent |

Logistic regression is a classification algorithm despite the name: it outputs a probability score between 0 and 1 rather than an unbounded continuous value.

#### Sigmoid Function

<figure><img src="../../../.gitbook/assets/image (104).png" alt=""><figcaption></figcaption></figure>

The sigmoid function maps any input value (from negative to positive infinity) to an output between 0 and 1, producing an S-shaped curve: low for negative inputs, a steep transition near zero, plateauing for positive inputs. This bounded, smooth output makes it suitable for representing probability.

{% hint style="info" %}
This formula converts a raw weighted score into a probability between 0 and 1. `z` is the same kind of weighted sum of input features used in linear regression; the sigmoid squashes that unbounded value into a usable probability range instead of leaving it as an arbitrary number. `e` is Euler's number, a fixed mathematical constant, not a variable you need to tune.
{% endhint %}

```python
P(x) = 1 / (1 + e^-z)
```

| Symbol | Meaning                                                                                      |
| ------ | -------------------------------------------------------------------------------------------- |
| `P(x)` | Predicted probability of the positive class                                                  |
| `e`    | Euler's number (≈2.718)                                                                      |
| `z`    | Linear combination of input features and learned weights: `z = m1x1 + m2x2 + ... + mnxn + c` |

A spam filter built on logistic regression scores each email using features like sender address and keyword presence, then classifies it as spam if the resulting probability exceeds a set threshold (e.g., 0.8).

#### Decision Boundary and Hyperplane

<figure><img src="../../../.gitbook/assets/image (105).png" alt=""><figcaption></figcaption></figure>

The decision boundary is the cutoff that separates predicted classes based on probability score. With two features it is a line; with three it is a plane; with more than three features (higher-dimensional space) it generalizes to a hyperplane, a subspace one dimension smaller than the feature space. The hyperplane's position is set by the model's learned coefficients and the chosen threshold probability.

| Threshold Comparison   | Classification |
| ---------------------- | -------------- |
| `P(x)` above threshold | Positive class |
| `P(x)` below threshold | Negative class |

Default threshold is typically 0.5, adjustable to trade off false positives against false negatives. Raising the threshold (e.g., to 0.6) requires higher predicted confidence before an instance is classified as positive; an email scoring 0.8 would be classified as spam under a 0.5 threshold, but would need to exceed 0.6 under a stricter one.

<figure><img src="../../../.gitbook/assets/image (106).png" alt=""><figcaption></figcaption></figure>

#### Data Assumptions

| Assumption            | Requirement                                                                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Binary outcome        | Target variable has exactly two possible categorical outcomes                                                                                       |
| Linearity of log odds | Predictor variables have a linear relationship with the log-odds (logarithm of the probability ratio between the event occurring and not occurring) |
| Low multicollinearity | Predictor variables should not be highly correlated with each other, which would obscure their individual effects on the outcome                    |
| Large sample size     | Larger datasets produce more reliable parameter estimates                                                                                           |

***

### Decision Trees

<figure><img src="../../../.gitbook/assets/image (107).png" alt=""><figcaption></figcaption></figure>

A decision tree is a supervised learning algorithm used for both classification and regression. It predicts a target value by applying a sequence of learned decision rules across the data's features, producing an interpretable tree-like structure.

#### Structure

| Component     | Role                                                                                                  |
| ------------- | ----------------------------------------------------------------------------------------------------- |
| Root node     | Starting point of the tree; contains the full dataset                                                 |
| Internal node | Represents a feature; branches into two or more child nodes based on a decision rule for that feature |
| Leaf node     | Terminal node; represents the final predicted class or value                                          |

#### Splitting Criteria

At each node, the algorithm selects the feature that produces the purest resulting subsets, using one of three measures: Gini impurity, entropy, or information gain. A lower impurity or entropy value indicates a more homogeneous subset.

**Gini Impurity**

{% hint style="info" %}
This formula estimates how mixed a group of labeled data is, by calculating the chance of misclassifying a random item if you guessed its class based on the group's current label proportions. A value of 0 means the group is perfectly pure (one class only); higher values mean the classes are more evenly mixed.
{% endhint %}

```
Gini(S) = 1 - Σ (pi)^2
```

`S` is the dataset; `pi` is the proportion of elements belonging to class `i`.

For a dataset with 30 instances of class A and 20 of class B: `pA = 0.6`, `pB = 0.4`.

```
Gini(S) = 1 - (0.6^2 + 0.4^2) = 1 - (0.36 + 0.16) = 0.48
```

**Entropy**

{% hint style="info" %}
Entropy quantifies how uncertain or disordered a group's class labels are. A value near 0 means the group is almost entirely one class (low disorder); a value near 1 (for a two-class problem) means the classes are close to a 50/50 split (maximum disorder).
{% endhint %}

```
Entropy(S) = -Σ pi * log2(pi)
```

Using the same 30/20 split (`pA = 0.6`, `pB = 0.4`):

```
Entropy(S) = -(0.6 * log2(0.6) + 0.4 * log2(0.4))
           = -(0.6 * -0.73697 + 0.4 * -1.32193)
           = 0.970954
```

**Information Gain**

{% hint style="info" %}
Information gain measures how much a specific feature reduces uncertainty (entropy) when used to split the data. The algorithm calculates this value for every candidate feature and picks the one that reduces entropy the most, since that feature separates the classes most effectively.
{% endhint %}

```
Information Gain(S, A) = Entropy(S) - Σ ((|Sv| / |S|) * Entropy(Sv))
```

`A` is the feature used for splitting; `Sv` is the subset of `S` where feature `A` equals value `v`.

Worked example: dataset `S` has 50 instances (two classes, A and B), split on feature `F` (values 1 and 2).

| Subset | Count | Class A | Class B | Entropy |
| ------ | ----- | ------- | ------- | ------- |
| F = 1  | 30    | 20      | 10      | 0.9183  |
| F = 2  | 20    | 10      | 10      | 1.0     |

```
Entropy(S) = 0.970954

Weighted Entropy = (30/50)*0.9183 + (20/50)*1.0
                  = 0.55098 + 0.4
                  = 0.95098

Information Gain(S, F) = 0.970954 - 0.95098 = 0.019974
```

#### Building the Tree

The algorithm recursively selects the best-splitting feature at each node, using Gini impurity, entropy, or information gain, and creates a branch for each feature value. This repeats on each resulting subset until a stopping condition is met.

| Stopping Condition  | Description                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------------- |
| Maximum depth       | Tree reaches a preset depth limit, preventing excessive complexity or overfitting              |
| Minimum data points | Node's data count falls below a threshold, ensuring splits are not based on very small subsets |
| Pure nodes          | All data points in the node belong to the same class; further splitting has no benefit         |

#### Worked Example: Playing Tennis

<figure><img src="../../../.gitbook/assets/image (108).png" alt=""><figcaption></figcaption></figure>

A weather dataset predicts whether tennis was played, using four features: Outlook (Sunny, Overcast, Rainy), Temperature (Hot, Mild, Cool), Humidity (High, Normal), and Wind (Weak, Strong).

<table data-search="false"><thead><tr><th>Play</th><th>Outlook</th><th>Temperature</th><th>Humidity</th><th>Wind</th></tr></thead><tbody><tr><td>No</td><td>Rainy</td><td>Cool</td><td>Normal</td><td>Weak</td></tr><tr><td>Yes</td><td>Sunny</td><td>Hot</td><td>Normal</td><td>Weak</td></tr><tr><td>No</td><td>Rainy</td><td>Cool</td><td>High</td><td>Strong</td></tr><tr><td>No</td><td>Rainy</td><td>Hot</td><td>High</td><td>Weak</td></tr><tr><td>Yes</td><td>Sunny</td><td>Mild</td><td>Normal</td><td>Weak</td></tr><tr><td>Yes</td><td>Sunny</td><td>Hot</td><td>Normal</td><td>Weak</td></tr><tr><td>No</td><td>Rainy</td><td>Hot</td><td>High</td><td>Strong</td></tr><tr><td>Yes</td><td>Overcast</td><td>Cool</td><td>High</td><td>Weak</td></tr><tr><td>No</td><td>Rainy</td><td>Hot</td><td>Normal</td><td>Strong</td></tr><tr><td>No</td><td>Rainy</td><td>Hot</td><td>High</td><td>Strong</td></tr></tbody></table>

1. Compute information gain (or Gini impurity) for each feature against the full dataset.
2. Select the feature with the highest gain as the root node. In this dataset, `Outlook` produces the largest reduction in entropy and becomes the root, with three branches: Sunny, Overcast, Rainy.
3. Recurse into each branch's subset and repeat the feature-selection process. Within the Sunny subset, `Humidity` produces the highest gain and becomes the next internal node, branching into High and Normal.
4. Continue recursively until a stopping condition (maximum depth, minimum data points, or a pure node) is reached at each branch.

```
Outlook
├── Sunny
│   └── Humidity
│       ├── High   → [leaf]
│       └── Normal → [leaf]
├── Overcast
│   └── (subset composition and further splits not specified in source)
└── Rainy
    └── (subset composition and further splits not specified in source)
```

#### Data Assumptions

| Assumption               | Detail                                                                                                             |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| No linearity requirement | Handles both linear and non-linear feature-target relationships, unlike linear regression                          |
| No normality requirement | Does not require normally distributed data, unlike some statistical methods                                        |
| Outlier tolerance        | Splits are based on feature value thresholds rather than distance calculations, limiting the influence of outliers |

***

### Naive Bayes

<figure><img src="../../../.gitbook/assets/image (109).png" alt=""><figcaption></figcaption></figure>

Naive Bayes is a probabilistic classification algorithm built on Bayes' theorem, applied to problems like spam filtering and sentiment analysis. It assumes conditional independence between features, an assumption often violated in real data, yet the algorithm performs well in practice despite this simplification.

#### Bayes' Theorem

Bayes' theorem calculates the updated probability of an event given new evidence, combining a prior belief with observed data.

{% hint style="info" %}
This formula answers: given that some evidence was observed, how likely is a specific hypothesis? It combines how common the hypothesis is in general (the prior) with how well the evidence matches that hypothesis (the likelihood), then normalizes by how common the evidence is overall. The result is a revised probability that accounts for both prior knowledge and the new observation.
{% endhint %}

```
P(A|B) = [P(B|A) * P(A)] / P(B)
```

| Term      | Meaning                                                  |
| --------- | -------------------------------------------------------- |
| `P(A\|B)` | Posterior probability: chance of A given that B occurred |
| `P(B\|A)` | Likelihood: chance of B occurring given A is true        |
| `P(A)`    | Prior probability of A                                   |
| `P(B)`    | Prior probability of B                                   |

**Worked example: diagnostic test accuracy**

A condition affects 1% of a population (`P(A) = 0.01`). A test correctly identifies affected individuals 95% of the time (`P(B|A) = 0.95`) and produces a false positive 5% of the time for unaffected individuals (`P(B|¬A) = 0.05`).

```
P(B) = P(B|A) * P(A) + P(B|¬A) * P(¬A)
     = (0.95 * 0.01) + (0.05 * 0.99)
     = 0.0095 + 0.0495
     = 0.059

P(A|B) = [P(B|A) * P(A)] / P(B)
        = 0.0095 / 0.059
        ≈ 0.161
```

Despite a 95% accurate test, a positive result only indicates a 16.1% actual probability of the condition, because the condition's low base rate in the population dominates the calculation. This illustrates why prior probability (base rate) cannot be ignored when interpreting test or classifier confidence.

#### How Naive Bayes Works

The classifier estimates the probability that a data point belongs to each class given its features, using the independence assumption to simplify the likelihood calculation.

1. **Calculate prior probabilities:** the baseline probability of each class before observing any features (e.g., 20% of emails are spam, 80% are not).
2. **Calculate likelihoods:** the probability of observing each feature given each class (e.g., probability of the word "free" appearing in a spam email versus a non-spam email).
3. **Apply Bayes' theorem:** combine priors and likelihoods to compute the posterior probability of each class for the new data point.
4. **Predict the class:** assign the data point to the class with the highest posterior probability.

The independence assumption (that features do not influence each other given the class) is frequently false in practice, since correlated features like co-occurring spam keywords do interact. The algorithm remains effective despite this violation.

#### Types of Naive Bayes Classifiers

| Type                    | Feature Type                             | Typical Use Case                                                       |
| ----------------------- | ---------------------------------------- | ---------------------------------------------------------------------- |
| Gaussian Naive Bayes    | Continuous, assumed normally distributed | Predicting an outcome from continuous inputs such as age or income     |
| Multinomial Naive Bayes | Discrete counts                          | Text classification using word frequency (e.g., spam filtering)        |
| Bernoulli Naive Bayes   | Binary (present/absent)                  | Document classification based on presence or absence of specific words |

#### Data Assumptions

| Assumption               | Requirement                                                                                              |
| ------------------------ | -------------------------------------------------------------------------------------------------------- |
| Feature independence     | Features are assumed conditionally independent given the class label                                     |
| Data distribution        | Classifier variant (Gaussian, Multinomial, Bernoulli) must match the actual distribution of the features |
| Sufficient training data | Adequate data volume is needed to estimate class and feature probabilities accurately                    |

***

### Support Vector Machines (SVMs)

<figure><img src="../../../.gitbook/assets/image (110).png" alt=""><figcaption></figcaption></figure>

Support Vector Machines (SVMs) are supervised learning algorithms for classification and regression, effective on high-dimensional data and non-linear feature relationships. An SVM finds the hyperplane that best separates classes or fits the regression target.

#### Maximizing the Margin

The margin is the distance between the separating hyperplane and the nearest data points of each class. Those nearest points are the support vectors, and they define the position of the hyperplane. Maximizing the margin produces a decision boundary less sensitive to noise and more likely to generalize to unseen data.

#### Linear SVM

A linear SVM applies when classes are linearly separable (a straight hyperplane can fully separate them). The algorithm finds the hyperplane that maximizes the margin while classifying all training points correctly.

<figure><img src="../../../.gitbook/assets/image (111).png" alt=""><figcaption></figcaption></figure>

{% hint style="info" %}
This equation defines the decision boundary itself: a straight line (in 2D) or flat plane (in higher dimensions) that separates two classes. The weight vector controls the boundary's orientation, and the bias term shifts it away from the origin. Once trained, classifying a new point means checking which side of this boundary it falls on.
{% endhint %}

```
w * x + b = 0
```

| Symbol | Meaning                                                 |
| ------ | ------------------------------------------------------- |
| `w`    | Weight vector, perpendicular to the hyperplane          |
| `x`    | Input feature vector                                    |
| `b`    | Bias term, shifts the hyperplane relative to the origin |

#### Non-Linear SVM

<figure><img src="../../../.gitbook/assets/image (112).png" alt=""><figcaption></figcaption></figure>

When classes cannot be separated by a straight hyperplane, non-linear SVMs apply a kernel function to project the data into a higher-dimensional space where a linear separator does exist. That linear boundary, mapped back to the original feature space, corresponds to a non-linear decision boundary.

| Kernel                      | Mechanism                                                                                                                                    |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Polynomial                  | Adds polynomial terms (x², x³, etc.) to model curved decision boundaries                                                                     |
| Radial Basis Function (RBF) | Uses a Gaussian function to project data into higher-dimensional space; handles complex non-linear patterns, widely used as a default choice |
| Sigmoid                     | Applies a sigmoid-shaped mapping, structurally similar to the function used in logistic regression                                           |

Kernel choice depends on the data's structure and the desired model complexity. Non-linear SVMs with an appropriate kernel are commonly applied to image classification tasks where feature relationships (texture, shape) are not linearly separable.

#### SVM Optimization Problem

{% hint style="info" %}
This formulation searches for the hyperplane with the widest possible margin. Minimizing the weight vector's magnitude is mathematically equivalent to maximizing the margin width. The constraint ensures every training point is classified correctly and lies at least the margin distance from the boundary.
{% endhint %}

```
Minimize: 1/2 ||w||^2
Subject to: yi(w * xi + b) >= 1 for all i
```

| Symbol | Meaning                                |
| ------ | -------------------------------------- |
| `w`    | Weight vector defining the hyperplane  |
| `xi`   | Feature vector for data point i        |
| `yi`   | Class label for data point i (-1 or 1) |
| `b`    | Bias term                              |

#### Data Assumptions

| Assumption                    | Detail                                                                                   |
| ----------------------------- | ---------------------------------------------------------------------------------------- |
| No distributional assumptions | Does not require the data to follow a specific statistical distribution                  |
| Handles high dimensionality   | Effective when feature count exceeds data point count                                    |
| Outlier tolerance             | Optimizes for margin width rather than fitting every point, reducing outlier sensitivity |

***

## Unsupervised Learning Algorithms

### Unsupervised Learning Algorithms

Analyzes unlabeled data to surface hidden patterns, groupings, and structure, without predefined labels or target outcomes (contrast with supervised learning, which trains on labeled examples).

#### Problem Categories

| Category                 | Description                                                  | Example Use Case                                 |
| ------------------------ | ------------------------------------------------------------ | ------------------------------------------------ |
| Clustering               | Groups data points by shared characteristics                 | Segmenting customers by purchasing behavior      |
| Dimensionality Reduction | Reduces feature count while preserving essential information | Compressing image data with minimal quality loss |
| Anomaly Detection        | Flags data points that deviate significantly from the norm   | Detecting fraudulent transactions                |

#### Core Concepts

| Term                     | Definition                                                                                                                                                                                             |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Unlabeled Data           | Data with no predefined labels or target variable; algorithms rely only on inherent feature patterns                                                                                                   |
| Clustering Tendency      | The degree to which a dataset naturally forms groups; assessed before running a clustering algorithm, since uniformly distributed data will not produce meaningful clusters                            |
| Dimensionality           | The number of features in a dataset; high dimensionality raises computational cost and causes the curse of dimensionality, where distances between points become less meaningful as sparsity increases |
| Intrinsic Dimensionality | The minimum number of dimensions needed to represent a dataset's essential structure; dimensionality reduction techniques aim to preserve this while dropping redundant features                       |
| Anomaly                  | A data point that deviates significantly from expected patterns; relevant to fraud detection, network security, and system monitoring                                                                  |
| Outlier                  | A data point distant from the majority of the dataset; broader in scope than anomaly, may indicate data collection errors or a genuinely rare but valid observation                                    |

#### Similarity Measures

Distance and similarity calculations underpin most clustering and nearest-neighbor algorithms. Choice of measure depends on data type and algorithm.

| Measure            | Calculation                                                          | Notes                                                                                            |
| ------------------ | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Euclidean Distance | Straight-line distance between two points in multi-dimensional space | Standard default for continuous numeric features                                                 |
| Cosine Similarity  | Angle between two feature vectors                                    | Higher value = greater similarity; commonly used for high-dimensional or sparse data (e.g. text) |
| Manhattan Distance | Sum of absolute differences across coordinates                       | Less sensitive to large single-axis deviations than Euclidean distance                           |

#### Cluster Validity

Assesses whether clusters produced by an algorithm are meaningful.

| Metric     | Measures                              | Interpretation                  |
| ---------- | ------------------------------------- | ------------------------------- |
| Cohesion   | Similarity of points within a cluster | Higher = more compact cluster   |
| Separation | Difference between distinct clusters  | Higher = more distinct clusters |

{% hint style="info" %}
Silhouette score and Davies-Bouldin index are standard indices that quantify cohesion and separation together, used to determine the optimal number of clusters for a given dataset.
{% endhint %}

#### Feature Scaling

Normalizes feature ranges so no single feature dominates distance-based calculations.

| Technique                               | Effect                                               |
| --------------------------------------- | ---------------------------------------------------- |
| Min-Max Scaling                         | Rescales features to a fixed range (commonly 0 to 1) |
| Standardization (Z-score normalization) | Transforms features to zero mean and unit variance   |

***

### K-Means Clustering

<figure><img src="../../../.gitbook/assets/image (113).png" alt=""><figcaption></figcaption></figure>

Partitions a dataset into `K` non-overlapping clusters by minimizing within-cluster variance, using distance between data points (typically Euclidean distance) as the similarity measure. Applies to unsupervised segmentation tasks such as grouping entities by behavioral or feature similarity.

#### Algorithm

1. **Initialization:** Randomly select `K` data points as initial centroids.
2. **Assignment:** Assign each data point to the nearest centroid using a distance metric (commonly Euclidean distance).
3. **Update:** Recalculate each centroid as the mean of all points assigned to its cluster.
4. **Iteration:** Repeat steps 2 and 3 until centroids stabilize or a maximum iteration count is reached.

#### Euclidean Distance

Calculates the straight-line distance between two data points `x` and `y` across `n` features.

{% hint style="info" %}
This formula measures how far apart two data points are by treating each feature as a spatial coordinate. It squares the difference between matching features, sums those squared differences, then takes the square root, producing a single number that gets larger as the points become less similar. `xi` and `yi` refer to the value of the same feature for point `x` and point `y` respectively.
{% endhint %}

```python
d(x, y) = sqrt(Σ (xi - yi)^2)
```

#### Choosing Optimal K

No single method determines `K` reliably; the elbow method, silhouette analysis, and domain context are typically combined.

**Elbow Method:**

<figure><img src="../../../.gitbook/assets/image (114).png" alt=""><figcaption></figcaption></figure>

1. Run K-means across a range of `K` values, starting from 1.
2. Calculate the within-cluster sum of squares (WCSS) for each `K`. Lower WCSS indicates tighter clusters.
3. Plot WCSS against `K`.
4. Identify the point where WCSS decreases at a slower rate (the elbow). This marks a balance between under- and over-fitting; increasing `K` past this point risks fitting noise rather than structure.

**Silhouette Analysis:**

<figure><img src="../../../.gitbook/assets/image (115).png" alt=""><figcaption></figcaption></figure>

1. Run K-means across a range of `K` values.
2. Calculate each point's silhouette score.
3. Average the silhouette scores for each `K`.
4. Select the `K` with the highest average score.

| Score Range | Interpretation                                                                   |
| ----------- | -------------------------------------------------------------------------------- |
| Close to 1  | Point is well-matched to its own cluster, poorly matched to neighboring clusters |
| Close to 0  | Point sits on or near the boundary between two clusters                          |
| Close to -1 | Point is likely assigned to the wrong cluster                                    |

Beyond these two methods, the choice of `K` also depends on computational cost (higher `K` increases resource use) and whether the resulting clusters remain interpretable for the task at hand.

#### Data Assumptions

| Assumption    | Detail                                      | Consequence if Violated                                                                              |
| ------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Cluster shape | Assumes spherical, similarly sized clusters | Performs poorly on clusters with complex shapes or uneven sizes                                      |
| Feature scale | Distance calculation is scale-sensitive     | Features with larger numeric ranges dominate results unless data is standardized or normalized first |
| Outliers      | Centroids are pulled toward outlying points | Cluster centers become distorted, degrading cluster quality                                          |

***

### Principal Component Analysis (PCA)

<figure><img src="../../../.gitbook/assets/image (116).png" alt=""><figcaption></figcaption></figure>

Principal Component Analysis (PCA) reduces high-dimensional data into a lower-dimensional representation while preserving as much of the original variance as possible. It works by identifying principal components: new variables that are linear combinations of the original features, ordered by how much variance each one captures. Common applications include feature extraction, data visualization, and noise reduction.

<figure><img src="../../../.gitbook/assets/image (117).png" alt=""><figcaption></figcaption></figure>

#### Core Concepts

| Concept     | Definition                                                                                                                       |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Variance    | Spread of data points around the mean; PCA selects components that maximize variance to retain the most information              |
| Covariance  | Relationship between two variables; PCA uses the covariance between features to find directions of maximum variance              |
| Eigenvector | Direction of a principal component in feature space                                                                              |
| Eigenvalue  | Amount of variance explained by the corresponding eigenvector; larger eigenvalues indicate components that capture more variance |

#### PCA Algorithm

1. Standardize the data (subtract the mean, divide by standard deviation) so all features share the same scale.
2. Calculate the covariance matrix of the standardized data.
3. Compute the eigenvectors and eigenvalues of the covariance matrix.
4. Sort eigenvectors in descending order of their eigenvalues.
5. Select the top `k` eigenvectors as the principal components.
6. Project the original data onto the selected eigenvectors to produce the lower-dimensional representation.

#### Eigenvectors and Eigenvalues

An eigenvector is a vector that keeps the same direction after a matrix transformation is applied to it; it only scales in length. The scale factor is the eigenvalue.

{% hint style="info" %}
This equation is checking whether a vector `v` keeps pointing in the same direction after being transformed by matrix `A`, only changing in length. If it does, `v` is an eigenvector of `A`, and `λ` is the number that describes how much longer or shorter it becomes.
{% endhint %}

```python
A * v = λ * v
```

<figure><img src="../../../.gitbook/assets/image (118).png" alt=""><figcaption></figcaption></figure>

Example: for transformation matrix `A = [[2, 0], [0, 1]]` applied to vector `v = [1, 0]`, the result is `[2, 0]`, the same direction as `v`, scaled by a factor of 2. Here `v = [1, 0]` is the eigenvector and `λ = 2` is the eigenvalue.

```python
A = [[2, 0],
     [0, 1]]

A * v = [[2, 0],
         [0, 1]] * [1, 0] = [2, 0]
```

#### Eigenvalue Equation in PCA

{% hint style="info" %}
This equation applies the same eigenvector logic to the covariance matrix of the dataset instead of an arbitrary transformation. Solving it identifies the directions in the data (eigenvectors) along which variance is highest, and how much variance each direction accounts for (eigenvalues). Higher eigenvalues mark the more informative directions to keep.
{% endhint %}

```python
C * v = λ * v
```

| Variable | Meaning                                          |
| -------- | ------------------------------------------------ |
| C        | Covariance matrix of the standardized data       |
| v        | Eigenvector; direction of a principal component  |
| λ        | Eigenvalue; variance explained by that component |

**Solving methods:**

* Eigenvalue decomposition: computes eigenvalues and eigenvectors directly.
* Singular Value Decomposition (SVD): numerically more stable; decomposes the data matrix into singular vectors and values related to the covariance matrix's eigenvectors and eigenvalues.

#### Selecting and Applying Principal Components

Eigenvectors are sorted by eigenvalue in descending order; the top `k` are retained as the new feature space.

{% hint style="info" %}
This equation projects the original dataset onto the reduced set of directions selected in the previous step, producing the lower-dimensional version of the data.
{% endhint %}

```python
Y = X * V
```

| Variable | Meaning                                         |
| -------- | ----------------------------------------------- |
| Y        | Transformed data in the lower-dimensional space |
| X        | Original data matrix                            |
| V        | Matrix of selected eigenvectors                 |

#### Choosing the Number of Components

Plot the explained variance ratio (proportion of total variance captured by each component) against the number of components, and select enough components to retain a target percentage of total variance (commonly 95%).

#### Data Assumptions

| Assumption  | Detail                                                                    |
| ----------- | ------------------------------------------------------------------------- |
| Linearity   | Assumes relationships between features are linear                         |
| Correlation | Performs best when features are significantly correlated                  |
| Scale       | Sensitive to feature scale; data must be standardized before applying PCA |

***

### Anomaly Detection

<figure><img src="../../../.gitbook/assets/image (119).png" alt=""><figcaption></figcaption></figure>

Anomaly detection (outlier detection) identifies data points that deviate significantly from normal behavior in a dataset, without requiring labeled examples of what constitutes an anomaly. Applications include fraud detection, system failure identification, and intrusion detection.

#### Anomaly Types

| Type               | Definition                                                                                          | Example                                                                                       |
| ------------------ | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Point Anomaly      | A single data point differs significantly from the rest of the dataset                              | A sudden spike in network traffic; an unusually large transaction amount                      |
| Contextual Anomaly | A data point is anomalous only within a specific context, not in isolation                          | A 30°C reading is normal in summer but anomalous in winter                                    |
| Collective Anomaly | A group of data points deviates from normal behavior collectively, even if individual points do not | A surge in login attempts from multiple unknown IP addresses, indicating a coordinated attack |

#### Detection Technique Categories

| Category                       | Approach                                                                                                           | Example Methods                                             |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| Statistical Methods            | Assume normal data follows a specific distribution (e.g. Gaussian); flag points that deviate significantly from it | Z-score, modified z-score, boxplots                         |
| Clustering-Based Methods       | Group similar points together; flag points that fall outside any cluster or belong to small, sparse clusters       | K-means clustering, density-based clustering                |
| Machine Learning-Based Methods | Learn patterns from normal data; flag points that do not conform to learned patterns                               | One-Class SVM, Isolation Forest, Local Outlier Factor (LOF) |

#### One-Class SVM

<figure><img src="../../../.gitbook/assets/image (120).png" alt=""><figcaption></figcaption></figure>

One-Class Support Vector Machine (SVM) learns a decision boundary that encloses normal data points; any point falling outside that boundary is flagged as an outlier. It supports kernel functions to handle non-linear boundaries, consistent with standard SVM classifiers.

#### Isolation Forest

<figure><img src="../../../.gitbook/assets/image (121).png" alt=""><figcaption></figcaption></figure>

Isolation Forest isolates anomalies by recursively partitioning the data: at each step, a random feature and random split value are chosen, repeating until every point is isolated in its own leaf node. Anomalies require fewer partitions to isolate than normal points, since they are sparse and differ significantly from the bulk of the data, resulting in shorter average path lengths across the constructed isolation trees.

{% hint style="info" %}
This formula converts a data point's average isolation path length into a score between 0 and 1. Points that get isolated in very few partitioning steps (short path length) produce scores near 1, meaning they are likely anomalies. Points that require many steps to isolate (typical of normal, densely packed data) produce scores near 0.5. `E(h(x))` is the average number of partitioning steps needed to isolate point `x` across multiple trees; `c(n)` is a normalization constant based on dataset size `n`.
{% endhint %}

```python
score(x) = 2^(-E(h(x)) / c(n))
```

| Variable | Meaning                                                                                                    |
| -------- | ---------------------------------------------------------------------------------------------------------- |
| E(h(x))  | Average path length to isolate point `x` across a collection of isolation trees                            |
| c(n)     | Normalization factor: average path length of an unsuccessful search in a Binary Search Tree with `n` nodes |
| n        | Number of data points                                                                                      |

Anomaly scores near 1 indicate a likely anomaly; scores near 0.5 indicate a likely normal point.

#### Local Outlier Factor (LOF)

<figure><img src="../../../.gitbook/assets/image (122).png" alt=""><figcaption></figcaption></figure>

Local Outlier Factor (LOF) is a density-based method that flags outliers by comparing a point's local density to the local density of its neighbors, making it effective in datasets where density varies across regions. A point with lower density than its neighbors is scored as more likely to be an outlier.

{% hint style="info" %}
This formula compares how densely a point's neighbors are packed against how densely the point itself is packed. If the point sits in a noticeably sparser area than its neighbors, the ratio rises above 1, marking it as a likely outlier. `lrd(p)` is the local density around point `p`; `lrd(o)` is the local density around each of its `k` nearest neighbors.
{% endhint %}

```python
LOF(p) = (Σ lrd(o) / k) / lrd(p)
```

| Variable | Meaning                                                                        |
| -------- | ------------------------------------------------------------------------------ |
| lrd(p)   | Local reachability density of point `p`                                        |
| lrd(o)   | Local reachability density of neighbor `o`, one of `p`'s `k` nearest neighbors |
| k        | Number of nearest neighbors considered                                         |

Higher LOF scores indicate a higher likelihood that the point is an outlier.

#### Local Reachability Density

{% hint style="info" %}
This formula turns a point's average distance to its neighbors into a density value: the larger the average reachability distance, the lower the resulting density. `reach_dist(p, o)` measures how far point `p` is from neighbor `o`, using whichever is larger: the true distance between them, or `o`'s own distance to its `k`th nearest neighbor. This prevents points already inside a dense cluster from producing artificially small distances.
{% endhint %}

```python
lrd(p) = 1 / (Σ reach_dist(p, o) / k)
```

`reach_dist(p, o)` is the maximum of the actual distance between `p` and `o`, and the k-distance of `o` (the distance from `o` to its own `k`th nearest neighbor). This ensures points in dense regions produce lower reachability distances, while points in sparse regions produce higher ones.

#### Data Assumptions

| Assumption               | Detail                                                                                                                   |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| Normal data distribution | Some statistical methods assume normal points follow a specific distribution (e.g. Gaussian)                             |
| Feature relevance        | Algorithm performance depends heavily on which features are selected                                                     |
| Labeled data             | Some machine learning-based methods require labeled training data despite anomaly detection generally being unsupervised |

***

## Reinforcement Learning Algorithms

### Reinforcement Learning Algorithms

Reinforcement learning (RL) is a machine learning paradigm where an agent learns a decision-making strategy through trial and error, using reward and penalty signals from an environment, rather than from labeled data (supervised learning) or unlabeled data (unsupervised learning). It is used for sequential decision-making problems in dynamic environments.

#### RL Algorithm Categories

| Category       | Approach                                                                                                | Tradeoff                                                                            |
| -------------- | ------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Model-Based RL | Agent builds an internal model of the environment and uses it to predict future states and plan actions | Reduces trial-and-error by planning ahead, requires an accurate environment model   |
| Model-Free RL  | Agent learns a policy directly from experience without modeling the environment                         | No model dependency, relies entirely on exploration and reward feedback to converge |

#### Core Concepts

| Concept     | Definition                                                                                                                     | Example                                                                |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| Agent       | The learner/decision-maker that selects actions and observes outcomes                                                          | A pathfinding robot, a game-playing program, an autonomous vehicle     |
| Environment | The external system the agent operates in and receives feedback from                                                           | A maze, a game board, a physical or simulated world                    |
| State       | A snapshot of the environment relevant to the agent's decision                                                                 | Robot's current location and nearby walls; a chessboard configuration  |
| Action      | A decision made by the agent that changes the environment                                                                      | Move forward, turn left, move a game piece                             |
| Reward      | Scalar feedback (positive, negative, or zero) indicating the desirability of an action                                         | Positive reward for progressing toward a goal, penalty for a collision |
| Policy      | A mapping from states to actions; can be deterministic (fixed action per state) or stochastic (probabilistic action selection) | Strategy dictating which move the agent makes given its current state  |

#### Value Function

The value function estimates the expected cumulative reward obtainable from a state or state-action pair, and is used by many RL algorithms to guide action selection toward higher long-term returns.

| Type                  | Estimates                                                                                                   |
| --------------------- | ----------------------------------------------------------------------------------------------------------- |
| State-value function  | Expected cumulative reward from a given state, following a specific policy                                  |
| Action-value function | Expected cumulative reward from taking a specific action in a given state, then following a specific policy |

#### Discount Factor

The discount factor (γ) weights the present value of future rewards, ranging from 0 to 1.

| Value       | Effect                                                       |
| ----------- | ------------------------------------------------------------ |
| γ = 0       | Agent considers only immediate rewards                       |
| γ = 1       | Agent weights all future rewards equally with immediate ones |
| Closer to 1 | Emphasizes long-term reward accumulation                     |
| Closer to 0 | Emphasizes short-term reward                                 |

#### Task Structure

| Type       | Characteristic                                                        | Example                           |
| ---------- | --------------------------------------------------------------------- | --------------------------------- |
| Episodic   | Interaction is divided into episodes, each ending at a terminal state | Reaching the goal in a maze       |
| Continuous | No terminal state, interaction continues indefinitely                 | Continuous control of a robot arm |

***

### Q-Learning

Q-learning is a model-free reinforcement learning algorithm that learns an optimal policy by estimating the Q-value: the expected cumulative reward of taking a given action in a given state and following the optimal policy afterward. It is model-free because the agent learns directly from trial-and-error interaction with the environment, without building a predictive model of that environment first.

#### The Q-Table

The Q-table stores the Q-value for every state-action pair. Rows represent states, columns represent actions, and each cell holds the estimated value of taking that action from that state.

| State/Action | Up   | Down | Left | Right |
| ------------ | ---- | ---- | ---- | ----- |
| S1           | -1.0 | 0.0  | -0.5 | 0.2   |
| S2           | 0.0  | 1.0  | 0.0  | -0.3  |
| S3           | 0.5  | -0.5 | 1.0  | 0.0   |
| S4           | -0.2 | 0.0  | -0.3 | 1.0   |

#### Q-Value Update Rule

The update rule is derived from the Bellman equation.

{% hint style="info" %}
This formula answers: given a new experience (state, action, reward, next state), how should the stored value estimate change? The current estimate is nudged toward a target made up of the reward just received plus the best possible value achievable from the next state. The learning rate controls how large that nudge is, and the discount factor controls how much weight is given to future value versus the immediate reward.
{% endhint %}

```python
Q(s, a) = Q(s, a) + α * [r + γ * max(Q(s', a')) - Q(s, a)]
```

| Term             | Meaning                                              |
| ---------------- | ---------------------------------------------------- |
| `Q(s, a)`        | Current estimated value of action `a` in state `s`   |
| `α` (alpha)      | Learning rate; weight given to new information       |
| `r`              | Reward received after taking action `a`              |
| `γ` (gamma)      | Discount factor; weight given to future rewards      |
| `max(Q(s', a'))` | Best known value achievable from the next state `s'` |

**Worked example** (grid-world robot, using the table above):

1. Robot is in `S1`, takes action `Right`, transitions to `S2`.
2. Reward received: `r = 0.5`. Learning rate `α = 0.1`. Discount factor `γ = 0.9`.
3. Best value from `S2`: `max(0.0, 1.0, 0.0, -0.3) = 1.0`.
4. `Q(S1, Right) = 0.2 + 0.1 * [0.5 + 0.9 * 1.0 - 0.2] = 0.2 + 0.1 * 1.2 = 0.32`

The stored value for `Q(S1, Right)` updates from `0.2` to `0.32`, reflecting the new experience.

#### Algorithm Steps

<figure><img src="../../../.gitbook/assets/image (124).png" alt=""><figcaption></figcaption></figure>

1. **Initialization:** Populate the Q-table with arbitrary starting values (commonly zero) or prior knowledge if available.
2. **Choose an action:** Select an action from the current state, balancing exploration and exploitation.
3. **Take action and observe:** Execute the action, observe the resulting state and reward.
4. **Update Q-value:** Apply the update rule using the observed reward and the best value from the new state.
5. **Update state:** Set the current state to the new state.
6. **Iterate:** Repeat steps 2 to 5 until Q-values converge or a stopping condition (iteration cap, time limit) is reached.

#### Exploration-Exploitation Trade-off

<figure><img src="../../../.gitbook/assets/image (125).png" alt=""><figcaption></figcaption></figure>

| Strategy     | Definition                                             | Effect                                               |
| ------------ | ------------------------------------------------------ | ---------------------------------------------------- |
| Exploration  | Agent tries actions regardless of known reward         | Enables discovery of better strategies               |
| Exploitation | Agent selects the action with the highest known reward | Maximizes short-term reward using existing knowledge |

**Epsilon-Greedy Strategy**

With probability epsilon (`ε`) the agent selects a random action (exploration); with probability `1-ε` it selects the current best-known action (exploitation).

| Epsilon Value   | Behavior                                                                 |
| --------------- | ------------------------------------------------------------------------ |
| High (e.g. 0.9) | Favors exploration; typical early in training                            |
| Low (e.g. 0.1)  | Favors exploitation; typical once the agent has learned useful estimates |

Epsilon is commonly decayed over training: high at the start to encourage broad exploration, lowered as the agent accumulates reliable Q-value estimates.

#### Data Assumptions

| Assumption             | Requirement                                                             |
| ---------------------- | ----------------------------------------------------------------------- |
| Markov property        | Next state depends only on the current state and action, not on history |
| Stationary environment | Transition probabilities and reward functions do not change over time   |

***

### SARSA (State-Action-Reward-State-Action)

<figure><img src="../../../.gitbook/assets/image (126).png" alt=""><figcaption></figcaption></figure>

SARSA is a model-free, on-policy reinforcement learning algorithm: it updates Q-values using the Q-value of the actual next action taken under the current policy, rather than the maximum possible Q-value of the next state. This is the key distinction from Q-learning, which is off-policy and updates toward the maximum Q-value regardless of which action the policy actually selects next.

#### Update Rule

{% hint style="info" %}
This formula updates the value estimate for the current state-action pair using the value of whatever action the policy actually selects next, rather than the best theoretically available action. The reward received plus the discounted value of that next actual action forms the target the current estimate is nudged toward. This is why the resulting values reflect the behavior of the policy being followed, including its exploratory moves.
{% endhint %}

```python
Q(s, a) <- Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
```

| Term       | Meaning                                                                 |
| ---------- | ----------------------------------------------------------------------- |
| `s`, `a`   | Current state and action                                                |
| `r`        | Reward received                                                         |
| `s'`, `a'` | Next state and the action actually taken there under the current policy |
| `α`        | Learning rate                                                           |
| `γ`        | Discount factor                                                         |

#### On-Policy vs Off-Policy

<figure><img src="../../../.gitbook/assets/image (127).png" alt=""><figcaption></figcaption></figure>

| Property       | SARSA (on-policy)                                                | Q-learning (off-policy)                                                                         |
| -------------- | ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Update target  | Q-value of the action actually taken in `s'`                     | Maximum Q-value over all actions in `s'`                                                        |
| Value learned  | Value of the current policy, including exploration               | Value of the optimal policy, independent of current behavior                                    |
| Risk tolerance | More conservative, avoids actions that could lead to instability | More exploratory, can converge to optimal policy faster in some cases                           |
| Data source    | Learns only from the policy being executed                       | Can learn from data generated by a different policy                                             |
| Suitability    | Preferred when safety and stability matter during learning       | Preferred when sample efficiency toward the optimal policy matters more than in-training safety |

<figure><img src="../../../.gitbook/assets/image (128).png" alt=""><figcaption></figcaption></figure>

#### Algorithm Steps

1. **Initialization:** Initialize the Q-table with arbitrary values (commonly zero) for each state-action pair.
2. **Choose an action:** In state `s`, select action `a` using an exploration-exploitation strategy (e.g. epsilon-greedy).
3. **Take action and observe:** Execute `a`, observe next state `s'` and reward `r`.
4. **Choose next action:** In state `s'`, select the next action `a'` using the same policy. This is what makes the algorithm on-policy.
5. **Update Q-value:** Apply the SARSA update rule to `Q(s, a)`.
6. **Update state and action:** Set `s = s'`, `a = a'`.
7. **Iterate:** Repeat steps 2 to 6 until Q-values converge or a maximum iteration count is reached.

```
SARSA step flow:
 [state s] -> epsilon-greedy select a
      |
 execute a -> observe (s', r)
      |
 epsilon-greedy select a' in s'
      |
 update Q(s,a) using Q(s',a')
      |
 s=s', a=a' -> repeat
```

#### Exploration-Exploitation Strategies

| Strategy       | Selection Method                                                                       | Effect in SARSA                                                                                |
| -------------- | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Epsilon-greedy | Random action with probability ε, greedy (highest Q-value) action with probability 1-ε | Exploration stays cautious since exploratory actions in `s'` directly affect the update target |
| Softmax        | Action selection probability scales with relative Q-value                              | Allows moderately good actions to be selected, producing smoother, more adaptive exploration   |

<figure><img src="../../../.gitbook/assets/image (129).png" alt=""><figcaption><p>Epsilon-greedy</p></figcaption></figure>

<figure><img src="../../../.gitbook/assets/image (131).png" alt=""><figcaption><p>Softmax</p></figcaption></figure>

#### Convergence and Parameters

| Parameter           | Low Value Effect                    | High Value Effect                          |
| ------------------- | ----------------------------------- | ------------------------------------------ |
| Learning rate (α)   | Stable convergence, slower learning | Faster updates, risk of instability        |
| Discount factor (γ) | Prioritizes immediate reward        | Prioritizes long-term reward (closer to 1) |

Convergence is reached once Q-values stop changing significantly with further training. SARSA converges under conditions including a sufficiently small learning rate and an exploration strategy that visits all state-action pairs infinitely often. Parameter combinations are typically identified through grid search or cross-validation.

#### Data Assumptions

| Assumption             | Requirement                                                           |
| ---------------------- | --------------------------------------------------------------------- |
| Markov property        | Next state depends only on the current state and action, not history  |
| Stationary environment | Transition probabilities and reward functions do not change over time |

***

## Introduction to Deep Learning

### Introduction to Deep Learning

Deep learning is a subset of machine learning that uses multilayer Artificial Neural Networks (ANNs) to learn hierarchical feature representations directly from raw data, without manual feature engineering. It underlies natural language processing, computer vision, and robotics applications. The design goal is to solve problems intractable for traditional AI by learning patterns from large data volumes, using a layered structure loosely modeled on biological neural processing.

#### Artificial Neural Networks (ANN)

An ANN consists of interconnected neurons organized in layers, with each connection assigned a weight representing connection strength. Training adjusts these weights based on input data so the network produces predictions or decisions.

#### Layers

| Layer  | Function                                                                                                              |
| ------ | --------------------------------------------------------------------------------------------------------------------- |
| Input  | Receives raw data                                                                                                     |
| Hidden | Performs computation and feature extraction; multiple hidden layers increase pattern complexity the network can learn |
| Output | Produces the final prediction or classification                                                                       |

#### Activation Functions

Activation functions introduce non-linearity into a network, determining whether a neuron activates based on its input.

| Function                     | Behavior                                                      |
| ---------------------------- | ------------------------------------------------------------- |
| Sigmoid                      | Maps input to a range between 0 and 1                         |
| Rectified Linear Unit (ReLU) | Outputs 0 for negative input, passes positive input unchanged |
| Tanh (Hyperbolic Tangent)    | Maps input to a range between -1 and 1                        |

#### Backpropagation

{% hint style="info" %}
Backpropagation computes how much each weight contributed to the network's prediction error, then adjusts every weight in the direction that reduces that error. This repeats over many training iterations so outputs converge toward the target values.
{% endhint %}

Backpropagation calculates the gradient of the loss function with respect to the network's weights, then updates weights to minimize loss. The process repeats iteratively during training.

#### Loss Function

A loss function measures the error between a network's predictions and the target values; training minimizes this value.

| Task Type      | Common Loss Function |
| -------------- | -------------------- |
| Regression     | Mean squared error   |
| Classification | Cross-entropy loss   |

#### Optimizer

An optimizer uses the gradients produced by backpropagation to update weights toward lower loss.

| Optimizer                         | Notes                               |
| --------------------------------- | ----------------------------------- |
| Stochastic Gradient Descent (SGD) | Baseline gradient-based update rule |
| Adam                              | Adaptive learning rate optimizer    |
| RMSprop                           | Adaptive learning rate optimizer    |

#### Hyperparameters

Hyperparameters are configured before training and control the learning process rather than being learned from data: learning rate, number of hidden layers, and neurons per layer are examples. Tuning them affects final model performance.

***

### Perceptrons

<figure><img src="../../../.gitbook/assets/image (139).png" alt=""><figcaption></figcaption></figure>

A perceptron is a simplified model of a biological neuron and the basic computational unit of a neural network. It takes weighted inputs, sums them, adds a bias, and passes the result through an activation function to produce a binary output.

#### Structure

```
  x1 ──w1──┐
  x2 ──w2──┼──▶ Σ(wi·xi) ──▶ (+b) ──▶ f(x) ──▶ y
  x3 ──w3──┘
```

| Component           | Symbol          | Function                                                                             |
| ------------------- | --------------- | ------------------------------------------------------------------------------------ |
| Input values        | x1, x2, ..., xn | Individual data features fed into the perceptron                                     |
| Weights             | w1, w2, ..., wn | Scale each input's contribution; can be positive or negative                         |
| Summation function  | Σ(wi · xi)      | Combines weighted inputs into a single value                                         |
| Bias                | b               | Shifts the summed value so the perceptron can activate even when all inputs are zero |
| Activation function | f               | Applies a threshold to the biased sum, producing the output                          |
| Output              | y               | Final binary decision or classification (0 or 1)                                     |

#### Worked Example: Binary Decision (Play Tennis)

A perceptron decides whether to play tennis using four categorical inputs, each mapped to a number:

| Feature     | Encoding                           |
| ----------- | ---------------------------------- |
| Outlook     | Sunny (0), Overcast (1), Rainy (2) |
| Temperature | Hot (0), Mild (1), Cool (2)        |
| Humidity    | High (0), Normal (1)               |
| Wind        | Weak (0), Strong (1)               |

Assigned weights and bias:

| Parameter | Feature     | Value |
| --------- | ----------- | ----- |
| w1        | Outlook     | 0.3   |
| w2        | Temperature | 0.2   |
| w3        | Humidity    | -0.4  |
| w4        | Wind        | -0.2  |
| b         | Bias        | 0.1   |

Activation function (step function):

```python
f(x) = 1 if x > 0, else 0
```

```python
def step_activation(x):
    """Step activation function."""
    return 1 if x > 0 else 0
```

For a day with Outlook=Sunny(0), Temperature=Mild(1), Humidity=High(0), Wind=Weak(0):

```python
weighted_sum = (0.3 * 0) + (0.2 * 1) + (-0.4 * 0) + (-0.2 * 0)  # = 0.2
total_input = weighted_sum + 0.1                                 # = 0.3
output = step_activation(total_input)                            # f(0.3) = 1
```

The output is 1, so the perceptron decides to play tennis. Full implementation:

```python
# Input features
outlook = 0
temperature = 1
humidity = 0
wind = 0

# Weights and bias
w1 = 0.3
w2 = 0.2
w3 = -0.4
w4 = -0.2
b = 0.1

# Calculate weighted sum
weighted_sum = (w1 * outlook) + (w2 * temperature) + (w3 * humidity) + (w4 * wind)

# Add bias
total_input = weighted_sum + b

# Apply activation function
output = step_activation(total_input)

print(f"Output: {output}")  # Output: 1 (Play Tennis)
```

#### Limitations

A single-layer perceptron can only learn linear decision boundaries and cannot classify data that is not linearly separable (dividable into two classes by a single straight line or hyperplane). The XOR function, which outputs true only when exactly one input is true, is the canonical example: no single straight line can separate its true and false outputs, so a single-layer perceptron cannot represent XOR.

***

### Neural Networks

<figure><img src="../../../.gitbook/assets/image (140).png" alt=""><figcaption></figcaption></figure>

A neural network with multiple layers, also called a Multi-Layer Perceptron (MLP), overcomes the linear-separability limits of a single-layer perceptron by combining an input layer, one or more hidden layers, and an output layer.

#### Neurons

A neuron receives inputs, applies weights and a bias, then passes the result through an activation function to produce an output. Unlike a perceptron's step function, a neuron can use continuous activation functions (sigmoid, ReLU, tanh), which lets it model non-linear relationships and produce continuous outputs.

#### Input Layer

<figure><img src="../../../.gitbook/assets/image (141).png" alt=""><figcaption></figcaption></figure>

The input layer is the network's entry point; each neuron corresponds to one feature of the input data. It forwards the raw feature values to the first hidden layer without transformation.

#### Hidden Layers

<figure><img src="../../../.gitbook/assets/image (142).png" alt=""><figcaption></figcaption></figure>

Each neuron in a hidden layer:

1. Receives input from every neuron in the previous layer.
2. Computes a weighted sum of those inputs.
3. Adds a bias term to the sum.
4. Applies an activation function to the result, then passes the output forward to the next layer.

Stacking multiple hidden layers lets the network learn increasingly abstract representations: earlier layers tend to learn simple features, later layers combine those into more complex ones.

#### Output Layer

<figure><img src="../../../.gitbook/assets/image (143).png" alt=""><figcaption></figcaption></figure>

The number of output neurons depends on the task:

| Task                       | Output Neurons | Typical Activation |
| -------------------------- | -------------- | ------------------ |
| Binary classification      | 1              | Sigmoid            |
| Multi-class classification | 1 per class    | Softmax            |

#### The Power of Multiple Layers

Stacking hidden layers with non-linear activation functions lets an MLP approximate non-linear decision boundaries, including problems like XOR that a single-layer perceptron cannot solve.

#### Activation Functions

An activation function introduces non-linearity into a neuron's output; without it, a multi-layer network would collapse to an equivalent linear model regardless of depth.

**Types of Activation Functions**

| Function                     | Range             | Characteristics                                                                                                              |
| ---------------------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Sigmoid                      | (0, 1)            | Historically common; prone to vanishing gradients in deep networks                                                           |
| ReLU (Rectified Linear Unit) | \[0, ∞)           | Outputs 0 for negative input, passes positive input unchanged; generally faster training and better performance than sigmoid |
| Tanh (Hyperbolic Tangent)    | (-1, 1)           | Similar to sigmoid but zero-centered                                                                                         |
| Softmax                      | (0, 1), sums to 1 | Converts a vector of raw scores into a probability distribution; used in output layers for multi-class classification        |

#### Training MLPs

Training adjusts an MLP's weights and biases to minimize the error between predictions and target values, using backpropagation combined with gradient descent.

**Backpropagation**

<figure><img src="../../../.gitbook/assets/image (144).png" alt=""><figcaption></figcaption></figure>

Backpropagation calculates the gradient of the loss function with respect to each weight and bias by propagating the error signal backward through the network, starting at the output layer.

1. **Forward pass:** input data is fed through the network to produce an output.
2. **Calculate error:** a loss function measures the difference between the predicted and actual target values.
3. **Backward pass:** the error signal propagates back through the network; the gradient of the loss with respect to each layer's weights and biases is computed using the calculus chain rule.
4. **Update weights and biases:** parameters are adjusted to reduce error, typically via gradient descent.

**Gradient Descent**

<figure><img src="../../../.gitbook/assets/image (145).png" alt=""><figcaption></figcaption></figure>

Gradient descent iteratively finds the minimum of the loss function by stepping in the direction of the negative gradient. The step size is set by the learning rate, a hyperparameter controlling how quickly the network updates.

1. **Initialize weights and biases:** start from random values.
2. **Calculate gradient:** use backpropagation to compute the loss gradient with respect to weights and biases.
3. **Update weights and biases:** subtract a fraction of the gradient, scaled by the learning rate, from the current values.
4. **Repeat:** continue steps 2–3 until the loss converges or a set number of iterations is reached.

***

### Convolutional Neural Networks (CNN)

Convolutional Neural Networks (CNNs) are neural networks optimized for grid-structured data such as images, exploiting spatial feature hierarchies for tasks like image recognition, object detection, and segmentation.

#### Layer Types

| Layer           | Function                                                                                                                                                                                                                                      |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Convolutional   | Applies learnable filters that slide across the input, computing a dot product at each position to produce a feature map highlighting learned patterns (edges, corners, textures). Multiple filters per layer detect different feature types. |
| Pooling         | Downsamples each feature map independently (max or average pooling) to reduce dimensionality, lowering computational cost and overfitting risk.                                                                                               |
| Fully Connected | Connects every neuron to every neuron in the next layer, as in a standard MLP; used near the network's end for final classification or regression.                                                                                            |

Convolutional and pooling layers alternate to build a feature hierarchy; the final pooling output is flattened and fed into fully connected layers for prediction.

#### Feature Maps and Hierarchical Feature Learning

<figure><img src="../../../.gitbook/assets/image (146).png" alt=""><figcaption></figcaption></figure>

A feature map is the output of a single convolutional filter, indicating where and how strongly a specific pattern appears in the input. Filter weights are learned during training, refining detection of increasingly complex visual elements as more data is seen.

| Depth               | Feature Level                     | Example                                           |
| ------------------- | --------------------------------- | ------------------------------------------------- |
| Initial layers      | Low-level (edges, blobs)          | Detecting vertical or horizontal edges            |
| Intermediate layers | Combined patterns                 | Identifying corners from combined edge detections |
| Deeper layers       | High-level (shapes, object parts) | Recognizing wheels, windows, or full objects      |

<figure><img src="../../../.gitbook/assets/image (132).png" alt=""><figcaption></figcaption></figure>

For a handwritten digit classification task, the first convolutional layer isolates edge and border transitions forming the digit's outline. The second convolutional layer combines those edges into interior structural detail, such as continuous curves, building a progressively richer representation before deeper layers assemble full shape recognition.

<figure><img src="../../../.gitbook/assets/image (133).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../.gitbook/assets/image (134).png" alt=""><figcaption></figcaption></figure>

#### Image Recognition Workflow

<figure><img src="../../../.gitbook/assets/image (135).png" alt=""><figcaption></figcaption></figure>

For an animal image classification task:

1. **Input layer:** raw image represented as a 3D tensor (height, width, channels).
2. **Convolutional layers:**
   * Layer 1 detects low-level features (edges, simple textures).
   * Layer 2 combines these into more complex patterns (corners, curves).
   * Layer 3 recognizes higher-level structures (shapes, object parts).
3. **Pooling layers:** reduce spatial dimensions of feature maps, lowering compute cost and improving robustness to small input translations.
4. **Fully connected layers:** flatten the final pooled output and perform classification (e.g., cat, dog, bird) based on extracted features.

#### Data Assumptions for a CNN

CNN effectiveness depends on the following properties holding for the input data:

| Assumption                        | Requirement                                                                                                    | Mechanism                                                                                              |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Grid-like structure               | Data organized as a 2D grid (images: height, width, channels) or 3D grid (video: height, width, time, channel) | Enables localized convolutional operations                                                             |
| Spatial feature hierarchy         | Simple, localized features (edges, corners) precede complex, abstract features (shapes, objects)               | Early layers capture low-level features; deeper layers build on them                                   |
| Feature locality                  | Meaningful relationships are confined to local neighborhoods (nearby pixels correlate more than distant ones)  | Convolutional filters operate over small receptive fields                                              |
| Feature stationarity              | A feature's meaning is independent of its position in the input                                                | Weight sharing: the same filter is applied at every position, detecting a feature anywhere in the data |
| Sufficient data and normalization | Large labeled datasets and normalized input ranges (e.g., 0 to 1 or -1 to 1)                                   | Insufficient data risks overfitting; unnormalized input destabilizes training                          |

***

### Recurrent Neural Networks (RNN)

Recurrent Neural Networks (RNNs) process sequential data by maintaining a hidden state that carries information from earlier steps forward, unlike feedforward networks which treat each input independently. This makes RNNs suited to natural language processing, speech recognition, and time series analysis.

#### Sequential Processing

<figure><img src="../../../.gitbook/assets/image (136).png" alt=""><figcaption></figcaption></figure>

At each time step, an RNN cell takes two inputs and produces two outputs:

| Direction | Element               | Description                                                      |
| --------- | --------------------- | ---------------------------------------------------------------- |
| Input     | Current input         | The data point at this position in the sequence (e.g., one word) |
| Input     | Previous hidden state | Accumulated information from all prior steps in the sequence     |
| Output    | Current output        | The prediction or result for this step                           |
| Output    | Updated hidden state  | Carries forward accumulated context to the next step             |

For the sequence "The dog ran across the field":

1. Initialize the hidden state to zero.
2. Process "The"; update the hidden state to reflect this input.
3. Process "dog"; the cell combines this word with the hidden state carrying context from "The."
4. Repeat for each subsequent word, accumulating sequence context in the hidden state at every step.

By the final word, the hidden state encodes information from the entire preceding sequence, which the network uses to inform its prediction.

#### Vanishing Gradient Problem

Training an RNN uses backpropagation through time (BPTT), which propagates the loss gradient backward across time steps to update weights. When per-step gradients are smaller than 1, repeated multiplication across many time steps causes the gradient to shrink toward zero as it moves backward. The result is that weights tied to early inputs receive negligible updates, so the network fails to learn long-range dependencies; the practical effect is that the influence of early sequence elements on the final output becomes minimal regardless of their actual relevance.

#### LSTM and GRU

<figure><img src="../../../.gitbook/assets/image (137).png" alt=""><figcaption></figcaption></figure>

Long Short-Term Memory (LSTM) and Gated Recurrent Unit (GRU) architectures introduce gating mechanisms to mitigate the vanishing gradient problem by controlling what information persists across time steps.

| Architecture | Gate Count | Gates                 | Mechanism                                                                                                                                                                                                    |
| ------------ | ---------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| LSTM         | 3          | Input, Forget, Output | Input gate controls new information entering the memory cell; forget gate controls how much existing cell content is retained or discarded; output gate controls what the cell exposes to the next time step |
| GRU          | 2          | Update, Reset         | Update gate controls how much of the previous hidden state is retained; reset gate controls how much of the previous hidden state is combined with the current input                                         |

<figure><img src="../../../.gitbook/assets/image (138).png" alt=""><figcaption></figcaption></figure>

GRUs achieve comparable performance to LSTMs in many tasks with lower computational cost due to having fewer gates.

#### Bidirectional RNNs

A bidirectional RNN runs two RNNs over the same sequence, one processing left to right and one right to left, then combines their hidden states at each time step. This gives each position access to both past and future context, which improves performance on tasks where the full sequence is available at inference time, such as natural language processing.

***

## Introduction to Generative AI

### Introduction to Generative AI

Generative AI is a Machine Learning subfield that generates new content resembling training data (text, images, audio, code), rather than classifying or predicting from existing data.

#### Generation Pipeline

1. **Training:** the model learns statistical relationships and patterns across a large example dataset.
2. **Generation:** new content is produced by sampling from the learned distribution, starting from a random seed and iteratively refining it.
3. **Evaluation:** output is assessed for quality, originality, and resemblance to real data, using subjective (human) or objective (metric-based) methods.

#### Model Types

| Architecture                         | Mechanism                                                                                                                                 | Primary Use Case                                              |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| Generative Adversarial Network (GAN) | A generator and discriminator train in opposition; the generator produces samples, the discriminator classifies them as real or generated | High-realism content synthesis                                |
| Variational Autoencoder (VAE)        | Data is encoded into a compressed latent space, then decoded to produce new instances                                                     | Controlled, diverse generation with explicit latent structure |
| Autoregressive Model                 | Output is generated sequentially, each element conditioned on prior elements                                                              | Text generation (token-by-token)                              |
| Diffusion Model                      | A forward process adds noise until data becomes pure noise; a learned reverse process removes noise to synthesize samples                 | Image generation from noise                                   |

```
┌────────────┐   generated sample   ┌────────────────┐
│ Generator  │ ───────────────────► │ Discriminator  │
│            │ ◄─────────────────── │                │
└────────────┘   real/fake label    └────────────────┘
      ▲              & gradient              │
      │                                      ▼
      └───────────── real training data ─────┘
```

The discriminator's classification error is backpropagated to both networks, improving the generator's realism and the discriminator's detection accuracy over training iterations. Insufficient discriminator feedback diversity in this loop is the mechanism behind mode collapse (below).

#### Core Concepts

| Term          | Definition                                                                                                   | Practical Implication                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| Latent Space  | A compressed internal representation where similar data points cluster together and dissimilar ones separate | Determines how controllable and interpretable generation is; VAEs sample from this space to produce output       |
| Sampling      | Selecting values from the learned distribution and mapping them to output space                              | Output quality and diversity depend on how well the distribution was learned and how sampling traverses it       |
| Mode Collapse | The generator converges on a narrow subset of possible outputs despite broader diversity in training data    | Indicates insufficient discriminator pressure or generator capacity; manifests as repetitive, low-variety output |
| Overfitting   | The model memorizes training data specifics, including noise, instead of generalizing                        | Reduces generation novelty; output closely resembles training examples rather than producing original variation  |

#### Evaluation Metrics

| Metric                           | Measures                                                            | Interpretation                                                        |
| -------------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Inception Score (IS)             | Image clarity and class diversity of generated samples              | Higher score indicates clearer, more diverse output                   |
| Fréchet Inception Distance (FID) | Statistical distance between generated and real image distributions | Lower score indicates closer match to real data (higher quality)      |
| BLEU                             | Similarity between generated and reference text                     | Higher score indicates closer fluency and accuracy match to reference |

***

### Large Language Models

Large language models (LLMs) are a class of artificial intelligence (AI) trained on large text corpora to perform translation, summarization, question answering, and text generation. They are built on the [transformer](https://arxiv.org/abs/1706.03762) architecture, which uses self-attention to model long-range dependencies between tokens, replacing the sequential processing used by recurrent neural networks (RNNs).

#### Defining Characteristics

| Characteristic           | Description                                                                                          |
| ------------------------ | ---------------------------------------------------------------------------------------------------- |
| Massive Scale            | Parameter counts in the billions to trillions, enabling capture of fine-grained language patterns    |
| Few-Shot Learning        | Capable of performing new tasks from a small number of examples, without large labeled training sets |
| Contextual Understanding | Maintains conversational or document-level context to produce coherent, relevant output              |

#### Core Concepts

| Concept                  | Description                                                                                                                   |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| Transformer Architecture | Processes an entire input sequence in parallel rather than token-by-token, improving throughput over RNNs                     |
| Tokenization             | Splits raw text into tokens (words, subwords, or characters) as the model's input unit                                        |
| Embeddings               | Numerical vector representations of tokens in a high-dimensional space; semantically similar tokens map to nearby vectors     |
| Encoder / Decoder        | Encoder processes input to build a contextual representation; decoder generates output text from that representation          |
| Self-Attention           | Computes pairwise attention scores between tokens to weight their relevance to one another, capturing long-range dependencies |
| Training                 | Uses unsupervised learning on unlabeled text, adjusting parameters via gradient descent to minimize prediction error          |

#### Tokenization

Text is converted to tokens before model processing. Tokens may be full words, subword units, or characters depending on the tokenizer.

```python
["I", "enjoy", "machine", "learning"]
```

#### Embeddings

Tokens are mapped to vectors that encode semantic meaning; tokens with related meaning are positioned closer together in the embedding space than unrelated tokens (e.g., "dog" and "puppy" are closer than "dog" and "chair").

#### Encoder-Decoder Flow

```
┌─────────────┐        ┌──────────────────┐        ┌─────────────┐
│ Input Text  │ ─────► │     Encoder      │ ─────► │  Contextual │
│  (tokens)   │        │ (builds meaning) │        │Representation│
└─────────────┘        └──────────────────┘        └──────┬──────┘
                                                            │
                                                            ▼
                                                     ┌──────────────┐
                                                     │   Decoder    │
                                                     │ (generates   │
                                                     │  output)     │
                                                     └──────┬───────┘
                                                            │
                                                            ▼
                                                     ┌──────────────┐
                                                     │ Output Text  │
                                                     └──────────────┘
```

The encoder converts input into a contextual representation; the decoder consumes that representation to produce output text (e.g., a translation or summary).

#### Self-Attention

Self-attention assigns a relevance score between every pair of tokens in a sequence, allowing the model to resolve dependencies regardless of token distance. In "The dog chased the ball that rolled under the couch," self-attention links "that" to "ball" despite the intervening words.

#### Training

Training is unsupervised: the model is exposed to unlabeled text and adjusts parameters via gradient descent to minimize the difference between predicted and actual next tokens (a loss function).

#### Example: Prompt-Based Generation

Given the prompt "Once upon a time, there was a fox named Ember," an LLM extends the text token-by-token using learned grammar, syntax, and narrative patterns:

```txt
Once upon a time, there was a fox named Ember. Ember was clever and restless, always testing the edges of the meadow. One evening, she followed a strange light into a clearing where the trees seemed to whisper...
```

***

### Diffusion Models

Diffusion models are a generative model class that uses iterative noise addition and removal to learn a data distribution, in contrast to Generative Adversarial Network (GAN) and Variational Autoencoder (VAE) approaches. This approach applies to image, audio, and other data generation tasks.

#### Text-to-Image Conditioning

To generate an image from a text prompt, a text encoder (a [Transformer](https://arxiv.org/abs/1706.03762) or [CLIP](https://openai.com/index/clip/)) converts the prompt into a latent representation that conditions the denoising process.

1. **Text encoding:** the prompt is converted into a high-dimensional vector capturing its semantic meaning, using a pretrained text encoder.
2. **Denoising conditioning:** the text vector conditions the denoising network; the loss function includes a term measuring the discrepancy between the generated image and the text embedding.
3. **Sampling:** starting from pure noise, the denoising network uses both the noisy image and the text embedding at each step to predict noise to remove, steering the output toward the prompt.
4. **Final generation:** after sufficient denoising steps, the model outputs an image consistent with the prompt.

#### Forward Process: Adding Noise

<figure><img src="../../../.gitbook/assets/image (147).png" alt=""><figcaption></figcaption></figure>

The forward process progressively adds noise to input data until it becomes pure noise (the "noising" process).

{% hint style="info" %}
This notation describes how much of the original data survives at each noise step versus how much has been replaced by random noise. The distribution `q` gives the probability of observing a particular noisy version of the data given the clean original; sampling from it produces the corrupted training signal the model later learns to reverse.
{% endhint %}

```python
x_T = q(x_T | x_0)
```

* `x_0`: original data (e.g., an image).
* `x_T`: fully noised data.
* `q(x_T | x_0)`: distribution of noised data given the original.

The forward process is defined as a sequence of intermediate steps:

```python
x_t = q(x_t | x_{t-1})
```

* `t`: time step, ranging from 0 to `T`.
* `q(x_t | x_{t-1})`: transition probability from step `t-1` to step `t`.

#### Reverse Process: Removing Noise

<figure><img src="../../../.gitbook/assets/image (148).png" alt=""><figcaption></figcaption></figure>

The reverse ("denoising") process learns to map noisy data back toward the original data distribution by training a network to predict the noise added at each step.

{% hint style="info" %}
This notation represents the model's best guess at a slightly-less-noisy version of the data, given the current noisy version. The parameters `θ` are the network's learned weights; the network is trained so that repeatedly applying this prediction, one step at a time, undoes the forward noising process.
{% endhint %}

```python
x_{t-1} = p_θ(x_{t-1} | x_t)
```

* `p_θ(x_{t-1} | x_t)`: learned distribution parameterized by model weights `θ`.

Training minimizes the difference between predicted and actual noise, typically using mean squared error (MSE):

{% hint style="info" %}
This objective compares the noise the network predicted against the noise that was actually injected during the forward process. Minimizing the squared difference between the two, averaged over many examples (`E[...]`), trains the network to identify exactly what noise was added at each step so it can be subtracted back out.
{% endhint %}

```python
L = E[||ε - ε_pred||^2]
```

* `ε`: actual noise added.
* `ε_pred`: predicted noise.

#### Noise Schedule

<figure><img src="../../../.gitbook/assets/image (149).png" alt=""><figcaption></figcaption></figure>

The noise schedule sets how much noise is added at each forward step. A linear schedule increases noise variance over time.

{% hint style="info" %}
This formula sets how aggressively noise is added as the process advances: early steps add less noise, later steps add more, scaling linearly between a minimum and maximum value. The choice of schedule affects how well the model learns to denoise across every stage of the process, not just the easy or hard extremes.
{% endhint %}

```python
β_t = β_min + (t / T) * (β_max - β_min)
```

* `β_t`: noise variance at step `t`.
* `β_min`, `β_max`: minimum and maximum variance bounds.

#### Denoising Network

The denoising network predicts noise at each time step, typically implemented as a convolutional neural network (CNN) or transformer depending on data complexity. Input is the noisy data `x_t`; output is the predicted noise. Architecture choice balances representational capacity against efficiency for large datasets and high-resolution images.

#### Training Workflow

1. Initialize denoising network parameters `θ`.
2. Apply the forward process to add noise per the noise schedule.
3. Run the reverse process to predict noise at each time step.
4. Compute loss between predicted and actual noise.
5. Update parameters via gradient descent.
6. Repeat across epochs until convergence.

#### Sampling Workflow

<figure><img src="../../../.gitbook/assets/image (150).png" alt=""><figcaption></figcaption></figure>

{% hint style="info" %}
This notation describes recovering a clean sample by starting from pure noise and applying the learned reverse distribution. `x_T` is random noise with no structure; `p_θ(x_0 | x_T)` is the full reverse trajectory the trained network applies to arrive at a coherent output.
{% endhint %}

```python
x_0 = p_θ(x_0 | x_T)
```

1. Initialize with pure noise `x_T`.
2. For each step `t` from `T` to 1, use the denoising network to predict and remove noise.
3. After `T` steps, `x_0` is the generated sample.

#### Data Assumptions

| Assumption               | Description                                                                                                                     |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------- |
| Markov Property          | Each forward or reverse step depends only on the immediately preceding step, not the full process history                       |
| Static Data Distribution | The model is trained on a fixed dataset and assumes the underlying data distribution does not change during training            |
| Smoothness Assumption    | Small changes in input data are assumed to produce small changes in output, aiding structure learning; not a strict requirement |

***

