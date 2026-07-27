# Supervised Learning Algorithms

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

<figure><img src="../../../../.gitbook/assets/image (101).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (102).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (103).png" alt=""><figcaption></figcaption></figure>

Logistic regression is a supervised learning algorithm used for binary classification, predicting a categorical outcome with two possible values (0/1, true/false) rather than a continuous value. It models the probability that an input belongs to the positive class using a sigmoid function.

#### Classification vs. Regression

| Task Type      | Predicts          | Example                                                                   |
| -------------- | ----------------- | ------------------------------------------------------------------------- |
| Regression     | Continuous value  | House price, temperature                                                  |
| Classification | Discrete category | Spam or not spam, disease present or absent, fraudulent or not fraudulent |

Logistic regression is a classification algorithm despite the name: it outputs a probability score between 0 and 1 rather than an unbounded continuous value.

#### Sigmoid Function

<figure><img src="../../../../.gitbook/assets/image (104).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (105).png" alt=""><figcaption></figcaption></figure>

The decision boundary is the cutoff that separates predicted classes based on probability score. With two features it is a line; with three it is a plane; with more than three features (higher-dimensional space) it generalizes to a hyperplane, a subspace one dimension smaller than the feature space. The hyperplane's position is set by the model's learned coefficients and the chosen threshold probability.

| Threshold Comparison   | Classification |
| ---------------------- | -------------- |
| `P(x)` above threshold | Positive class |
| `P(x)` below threshold | Negative class |

Default threshold is typically 0.5, adjustable to trade off false positives against false negatives. Raising the threshold (e.g., to 0.6) requires higher predicted confidence before an instance is classified as positive; an email scoring 0.8 would be classified as spam under a 0.5 threshold, but would need to exceed 0.6 under a stricter one.

<figure><img src="../../../../.gitbook/assets/image (106).png" alt=""><figcaption></figcaption></figure>

#### Data Assumptions

| Assumption            | Requirement                                                                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Binary outcome        | Target variable has exactly two possible categorical outcomes                                                                                       |
| Linearity of log odds | Predictor variables have a linear relationship with the log-odds (logarithm of the probability ratio between the event occurring and not occurring) |
| Low multicollinearity | Predictor variables should not be highly correlated with each other, which would obscure their individual effects on the outcome                    |
| Large sample size     | Larger datasets produce more reliable parameter estimates                                                                                           |

***

### Decision Trees

<figure><img src="../../../../.gitbook/assets/image (107).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (108).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (109).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (110).png" alt=""><figcaption></figcaption></figure>

Support Vector Machines (SVMs) are supervised learning algorithms for classification and regression, effective on high-dimensional data and non-linear feature relationships. An SVM finds the hyperplane that best separates classes or fits the regression target.

#### Maximizing the Margin

The margin is the distance between the separating hyperplane and the nearest data points of each class. Those nearest points are the support vectors, and they define the position of the hyperplane. Maximizing the margin produces a decision boundary less sensitive to noise and more likely to generalize to unseen data.

#### Linear SVM

A linear SVM applies when classes are linearly separable (a straight hyperplane can fully separate them). The algorithm finds the hyperplane that maximizes the margin while classifying all training points correctly.

<figure><img src="../../../../.gitbook/assets/image (111).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (112).png" alt=""><figcaption></figcaption></figure>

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
