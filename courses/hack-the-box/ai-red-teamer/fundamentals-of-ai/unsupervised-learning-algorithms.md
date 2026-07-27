# Unsupervised Learning Algorithms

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

<figure><img src="../../../../.gitbook/assets/image (113).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (114).png" alt=""><figcaption></figcaption></figure>

1. Run K-means across a range of `K` values, starting from 1.
2. Calculate the within-cluster sum of squares (WCSS) for each `K`. Lower WCSS indicates tighter clusters.
3. Plot WCSS against `K`.
4. Identify the point where WCSS decreases at a slower rate (the elbow). This marks a balance between under- and over-fitting; increasing `K` past this point risks fitting noise rather than structure.

**Silhouette Analysis:**

<figure><img src="../../../../.gitbook/assets/image (115).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (116).png" alt=""><figcaption></figcaption></figure>

Principal Component Analysis (PCA) reduces high-dimensional data into a lower-dimensional representation while preserving as much of the original variance as possible. It works by identifying principal components: new variables that are linear combinations of the original features, ordered by how much variance each one captures. Common applications include feature extraction, data visualization, and noise reduction.

<figure><img src="../../../../.gitbook/assets/image (117).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (118).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (119).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (120).png" alt=""><figcaption></figcaption></figure>

One-Class Support Vector Machine (SVM) learns a decision boundary that encloses normal data points; any point falling outside that boundary is flagged as an outlier. It supports kernel functions to handle non-linear boundaries, consistent with standard SVM classifiers.

#### Isolation Forest

<figure><img src="../../../../.gitbook/assets/image (121).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (122).png" alt=""><figcaption></figcaption></figure>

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
