# Introduction

### Introduction

This module shifts from theoretical machine learning coverage to hands-on model construction, covering the full workflow of dataset exploration, training, and evaluation for three practical AI security models. Python code blocks provided throughout are intended for execution in a Jupyter notebook, either in a provided VM or a local environment.

#### Models Built in This Module

| Model                           | Purpose                                                                    |
| ------------------------------- | -------------------------------------------------------------------------- |
| Spam Classifier                 | Determines whether an SMS message is spam                                  |
| Network Anomaly Detection Model | Identifies abnormal or potentially malicious network traffic               |
| Malware Classifier              | Classifies malware using byteplots (visual representations of binary data) |

#### Prerequisites

| Capability           | Required Condition           | Why It Matters                                                                      |
| -------------------- | ---------------------------- | ----------------------------------------------------------------------------------- |
| Local model training | Minimum 4GB RAM, 4 CPU cores | Insufficient resources will slow or prevent training for most models in this module |

Sections marked interactive contain runnable code blocks, though not every interactive section includes a separate exercise.

***

### Environment Setup

Covers two setup paths for building models in this module: a vendor-hosted Jupyter virtual machine, or a local Python environment built with Miniconda. A local build requires at least 4GB RAM and generally trains faster than the hosted option.

#### The Playground

A hosted alternative for users without sufficient local hardware. Provides a Jupyter environment on a virtual machine, accessed via HTB VPN or PwnBox.

* Connect via VPN profile or PwnBox.
* Access Jupyter at `http://<VM-IP>:8888`.
* Spawn the VM and extend instance time from this section or any Model Evaluation section in the module.

<figure><img src="../../../../.gitbook/assets/image (153).png" alt=""><figcaption></figcaption></figure>

{% hint style="info" %}
The Playground is sufficient to follow the module but has limited performance for experimentation. A local environment on adequately powerful hardware trains faster and allows testing a wider range of training parameters.
{% endhint %}

#### Miniconda

Miniconda is a minimal installer for the [Anaconda](https://www.anaconda.com/) Python distribution. It installs the `conda` package manager and a base Python interpreter without Anaconda's full bundle of data science libraries, so packages are added selectively per project.

Reasons to use it over a stock Python install:

* Packages built for data science and ML workloads are often better optimized under conda's channels.
* `conda` resolves interdependent package versions automatically, which matters for deep learning stacks with many linked libraries.
* Each project can run in an isolated environment, preventing dependency conflicts across projects.

#### Installing Miniconda

**Windows**

Installed via [Scoop](https://scoop.sh/), a CLI package manager for Windows.

```powershell
C:\> Set-ExecutionPolicy RemoteSigned -scope CurrentUser  # allow local scripts
C:\> irm get.scoop.sh | iex
C:\> scoop bucket add extras
C:\> scoop install miniconda3
```

Verify after reopening PowerShell:

```powershell
C:\> conda --version
conda 24.9.2
```

**macOS**

Installed via [Homebrew](https://brew.sh/).

```bash
user01@workstation01:~$ /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
user01@workstation01:~$ brew install --cask miniconda
```

Verify after reopening the terminal:

```bash
user01@workstation01:~$ conda --version
conda 24.9.2
```

**Linux**

Installed directly from the official installer, run silently, then loaded into the current shell.

```bash
user01@workstation01:~$ wget https://repo.anaconda.com/miniconda/Miniconda3-latest-Linux-x86_64.sh
user01@workstation01:~$ chmod +x Miniconda3-latest-Linux-x86_64.sh
user01@workstation01:~$ ./Miniconda3-latest-Linux-x86_64.sh -b -u
user01@workstation01:~$ eval "$(/home/$USER/miniconda3/bin/conda shell.$(ps -p $$ -o comm=) hook)"
user01@workstation01:~$ conda --version
conda 24.9.2
```

#### Init

`conda init` registers the shell to recognize `conda`, enabling `conda activate` and general `conda` command availability. It edits shell config files (`.bashrc`, `.zshrc`) and requires a terminal restart to take effect.

```bash
user01@workstation01:~$ conda init
user01@workstation01:~$ conda config --add channels defaults
user01@workstation01:~$ conda config --add channels conda-forge
user01@workstation01:~$ conda config --add channels nvidia  # only if the host has an nvidia GPU
user01@workstation01:~$ conda config --add channels pytorch
user01@workstation01:~$ conda config --set channel_priority strict
```

#### Disabling Base Auto-Activation

By default, the `base` environment activates on every new shell (shown by a `(base)` prompt prefix). To disable this:

```bash
user01@workstation01:~$ conda config --set auto_activate_base false
```

This edits `condarc`; new shells no longer auto-activate `base`.

#### Managing Virtual Environments

Virtual environments isolate per-project dependencies from the system Python install and from each other. This matters for AI work because of dependency isolation (conflicting library versions across projects), clean project structure, reproducibility across systems, and system stability (no breakage of the global interpreter or other projects).

Create and manage an environment:

```bash
user01@workstation01:~$ conda create -n ai python=3.11
user01@workstation01:~$ conda activate ai
user01@workstation01:~$ conda deactivate
```

An active environment name appears in the prompt (e.g. `(ai)`); packages installed via `conda` or `pip` while active are scoped to that environment.

#### Essential Setup

`conda`'s curated channels do not cover every package; `pip` can be used inside an active conda environment to fill gaps.

```bash
user01@workstation01:~$ conda install -y numpy scipy pandas scikit-learn matplotlib seaborn transformers datasets tokenizers accelerate evaluate optimum huggingface_hub nltk category_encoders
user01@workstation01:~$ conda install -y pytorch torchvision torchaudio pytorch-cuda=12.4 -c pytorch -c nvidia
user01@workstation01:~$ pip install requests requests_toolbelt
```

#### Updates

```bash
user01@workstation01:~$ conda update --all
```

{% hint style="warning" %}
`conda update --all` only updates conda-installed packages within the active environment. Packages installed via `pip` are not touched by this command and must be updated separately; mixing `pip` and `conda` installs in the same environment raises the risk of dependency conflicts.
{% endhint %}

***

### JupyterLab

[JupyterLab](https://jupyterlab.readthedocs.io/) is a web-based interactive development environment for code, data, and visualization, widely used in data science and machine learning work.

Key properties: cell-based execution supports iterative experimentation; tight integration with `matplotlib` and `seaborn` supports inline data exploration; markdown and LaTeX support enables documentation alongside code.

#### Installation and Launch

```bash
user01@workstation01:~$ conda install -y jupyter jupyterlab notebook ipykernel
user01@workstation01:~$ jupyter lab
```

Run inside the target conda environment (e.g. `ai`). Launching opens the JupyterLab interface in a browser tab.

<figure><img src="../../../../.gitbook/assets/image (154).png" alt=""><figcaption></figcaption></figure>

#### Notebooks and Cells

A notebook combines code, text, and visualizations in cells of three types:

| Cell Type | Purpose                           |
| --------- | --------------------------------- |
| Code      | Executes code (Python, R, Julia)  |
| Markdown  | Formatted text, equations, images |
| Raw       | Untyped plain text                |

Create a notebook via the "Python 3" icon under Notebook in the Launcher.

<figure><img src="../../../../.gitbook/assets/image (155).png" alt=""><figcaption></figcaption></figure>

Execute a code cell with `Shift + Enter`.

```python
print("Hello, JupyterLab!")
```

<figure><img src="../../../../.gitbook/assets/image (156).png" alt=""><figcaption></figcaption></figure>

Add cells with the toolbar "+" button; select code or markdown type from the toolbar dropdown. Save with `Ctrl + S`; rename via right-click on the notebook tab or file browser entry.

#### Kernel State

The kernel is the backing process that executes code and holds runtime state. Notebooks are stateful: variables, functions, and imports from one cell remain accessible to all cells run afterward, and persist across out-of-order execution until the kernel restarts. This contrasts with a stateless execution model, where each run is isolated and retains nothing from prior runs.

{% hint style="warning" %}
Because state persists across cells regardless of their position in the notebook, running cells out of order can produce results based on stale or unexpected variable values. Redefining a variable and re-running its cell only affects cells executed after that point, not cells already run.
{% endhint %}

Example: a cell setting `x = 1`, followed later by a cell printing `x`, outputs `1`. If the first cell is changed to `x = 2` and re-run before the print cell, the print cell then outputs `2`, reflecting the updated state at time of execution rather than notebook order.

#### Data Exploration and Visualization

<figure><img src="../../../../.gitbook/assets/image (157).png" alt=""><figcaption></figcaption></figure>

JupyterLab integrates with `pandas`, `matplotlib`, and `seaborn` for inline data exploration. The example below builds a two-column DataFrame of random values, previews it with `.head()`, and plots the two columns against each other as a scatter plot, a common pattern for inspecting relationships between variables before modeling.

```python
import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

data = pd.DataFrame({
    "column1": np.random.rand(50),
    "column2": np.random.rand(50) * 10
})

print(data.head())

plt.scatter(data["column1"], data["column2"])
plt.xlabel("Column 1")
plt.ylabel("Column 2")
plt.title("Scatter Plot")
plt.show()
```

#### Restarting the Kernel

Restarting clears all variables, functions, and imported modules from memory without shutting down JupyterLab itself, useful when the environment state becomes cluttered or produces unexpected behavior.

1. Open the `Kernel` menu in the toolbar.
2. Select `Restart Kernel` (clears state, preserves existing cell outputs) or `Restart Kernel and Clear All Outputs` (also removes prior outputs).
3. Re-run any cells with variable definitions, imports, or computations needed to restore working state.

***

### Python Libraries for AI

Two libraries dominate Python-based AI/ML tooling: [Scikit-learn](https://scikit-learn.org) for classical machine learning and [PyTorch](https://pytorch.org) for deep learning.

#### Scikit-learn

`Scikit-learn` is built on NumPy, SciPy, and Matplotlib, offering a consistent API across a wide range of machine learning algorithms.

| Category              | Algorithms                                                                                                                                                |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Supervised Learning   | Linear Regression, Logistic Regression, Support Vector Machines (SVMs), Decision Trees, Naive Bayes, Ensemble Methods (Random Forests, Gradient Boosting) |
| Unsupervised Learning | Clustering (K-Means, DBSCAN), Dimensionality Reduction (PCA, t-SNE)                                                                                       |

It also provides model selection/hyperparameter tuning tools and data preprocessing utilities (scaling, missing value handling, categorical encoding).

#### Data Preprocessing

Feature scaling prevents large-magnitude features from dominating training.

| Scaler           | Method                                             |
| ---------------- | -------------------------------------------------- |
| `StandardScaler` | Removes the mean and scales to unit variance       |
| `MinMaxScaler`   | Scales features to a fixed range, typically 0 to 1 |
| `RobustScaler`   | Scales using statistics resistant to outliers      |

```python
from sklearn.preprocessing import StandardScaler

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
```

Categorical features must be converted to numeric form before use in most algorithms.

| Encoder         | Method                                    |
| --------------- | ----------------------------------------- |
| `OneHotEncoder` | Creates a binary column per category      |
| `LabelEncoder`  | Assigns a unique integer to each category |

```python
from sklearn.preprocessing import OneHotEncoder

encoder = OneHotEncoder()
X_encoded = encoder.fit_transform(X)
```

Missing values are handled through imputation rather than dropped.

| Imputer         | Method                                                                 |
| --------------- | ---------------------------------------------------------------------- |
| `SimpleImputer` | Replaces missing values using a strategy (mean, median, most frequent) |
| `KNNImputer`    | Imputes missing values using k-Nearest Neighbors                       |

```python
from sklearn.impute import SimpleImputer

imputer = SimpleImputer(strategy='mean')
X_imputed = imputer.fit_transform(X)
```

#### Model Selection and Evaluation

Splitting data into train/test sets measures generalization to unseen data; cross-validation extends this by testing across multiple folds.

```python
from sklearn.model_selection import train_test_split

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)
```

```python
from sklearn.model_selection import cross_val_score

scores = cross_val_score(model, X, y, cv=5)
```

| Metric Function                               | Use Case                               |
| --------------------------------------------- | -------------------------------------- |
| `accuracy_score`                              | Classification                         |
| `mean_squared_error`                          | Regression                             |
| `precision_score`, `recall_score`, `f1_score` | Classification with imbalanced classes |

```python
from sklearn.metrics import accuracy_score

accuracy = accuracy_score(y_test, y_pred)
```

#### Model Training and Prediction

1. Instantiate the estimator with hyperparameters.
2. Call `fit()` on the training data.
3. Call `predict()` on new data.

```python
from sklearn.linear_model import LogisticRegression

model = LogisticRegression(C=1.0)
model.fit(X_train, y_train)
y_pred = model.predict(X_test)
```

#### PyTorch

`PyTorch` is an open-source deep learning framework developed by Meta AI Research, providing a flexible interface for building and deploying neural networks.

#### Key Features

| Feature                      | Notes                                                                                                   |
| ---------------------------- | ------------------------------------------------------------------------------------------------------- |
| Deep Learning                | Supports construction of complex multi-layer neural network architectures                               |
| Dynamic Computational Graphs | Graph is built during the forward pass rather than defined statically in advance (contrast: TensorFlow) |
| GPU Support                  | Accelerates training for computationally intensive models                                               |
| TorchVision Integration      | Provides image datasets, pretrained models, and image transforms                                        |
| Automatic Differentiation    | `autograd` computes gradients automatically, removing manual backpropagation derivation                 |
| Community and Ecosystem      | Large ecosystem of supporting tools and libraries                                                       |

#### Dynamic Computational Graphs and Tensors

A dynamic computational graph is constructed on the fly during the forward pass, which simplifies building and debugging non-linear model architectures. Tensors are the core data structure: multi-dimensional arrays similar to NumPy arrays, but able to run on GPU.

```python
import torch

# Creating a tensor
x = torch.tensor([1.0, 2.0, 3.0])

# Tensors can be moved to GPU if available
if torch.cuda.is_available():
    x = x.to('cuda')
```

#### Building Models with PyTorch

`torch.nn` provides layers and modules for constructing neural networks.

| Approach             | Best For                                                   | Flexibility                           |
| -------------------- | ---------------------------------------------------------- | ------------------------------------- |
| `nn.Sequential`      | Simple, linear layer stacks                                | Low, layers execute strictly in order |
| `nn.Module` subclass | Complex topologies, shared layers, multiple inputs/outputs | High, forward pass is fully custom    |

```python
import torch.nn as nn

model = nn.Sequential(
    nn.Linear(784, 128),
    nn.ReLU(),
    nn.Linear(128, 10),
    nn.Softmax(dim=1)
)
```

```python
import torch.nn as nn

class CustomModel(nn.Module):
    def __init__(self):
        super(CustomModel, self).__init__()
        self.layer1 = nn.Linear(784, 128)
        self.relu = nn.ReLU()
        self.layer2 = nn.Linear(128, 10)
        self.softmax = nn.Softmax(dim=1)

    def forward(self, x):
        x = self.layer1(x)
        x = self.relu(x)
        x = self.layer2(x)
        x = self.softmax(x)
        return x

model = CustomModel()
```

#### Training and Evaluation

| Optimizer | Notes                                         |
| --------- | --------------------------------------------- |
| `Adam`    | Adaptive learning rate, commonly used default |
| `SGD`     | Stochastic Gradient Descent                   |
| `RMSprop` | Adaptive learning rate, alternative to Adam   |

```python
import torch.optim as optim

optimizer = optim.Adam(model.parameters(), lr=0.001)
```

| Loss Function       | Use Case                   |
| ------------------- | -------------------------- |
| `CrossEntropyLoss`  | Multi-class classification |
| `BCEWithLogitsLoss` | Binary classification      |
| `MSELoss`           | Regression                 |

```python
import torch.nn as nn

loss_fn = nn.CrossEntropyLoss()
```

```python
def accuracy(output, target):
    _, predicted = torch.max(output, 1)
    correct = (predicted == target).sum().item()
    return correct / len(target)
```

Training loop steps per batch: retrieve data, run the forward pass, compute loss, zero gradients, run the backward pass, then step the optimizer.

```python
import torch

epochs = 10
num_batches = 100

for epoch in range(epochs):
    for batch in range(num_batches):
        # Get batch of data
        x_batch, y_batch = get_batch(batch)
        
        # Forward pass
        y_pred = model(x_batch)
        
        # Calculate loss
        loss = loss_fn(y_pred, y_batch)
        
        # Backward pass and optimization
        optimizer.zero_grad()
        loss.backward()
        optimizer.step()
        
        # Optional: print loss or other metrics
        if batch % 10 == 0:
            print(f'Epoch [{epoch+1}/{epochs}], Batch [{batch+1}/{num_batches}], Loss: {loss.item():.4f}')
```

#### Data Loading and Preprocessing

`torch.utils.data.Dataset` and `DataLoader` handle data loading, batching, and shuffling.

```python
from torch.utils.data import Dataset, DataLoader

class CustomDataset(Dataset):
    def __init__(self, data, labels):
        self.data = data
        self.labels = labels

    def __len__(self):
        return len(self.data)

    def __getitem__(self, idx):
        return self.data[idx], self.labels[idx]

# Example usage
dataset = CustomDataset(data, labels)
dataloader = DataLoader(dataset, batch_size=32, shuffle=True)
```

#### Model Saving and Loading

```python
# Save model
torch.save(model.state_dict(), 'model.pth')

# Load model
model = CustomModel()
model.load_state_dict(torch.load('model.pth'))
model.eval()  # Set the model to evaluation mode
```

***

### Datasets

`Datasets`, collections of data used to train and evaluate models, directly influence model accuracy, generalization, and reliability. `Data preprocessing` converts raw data into a format a model can consume, and is a required step before training.

#### Understanding Datasets

Datasets used for analysis and model training generally take one of four forms:

* **Tabular data**: data arranged in rows and columns, as in a spreadsheet or database table.
* **Image data**: images represented numerically as pixel arrays.
* **Text data**: unstructured content such as sentences, paragraphs, or full documents.
* **Time series data**: sequential data points collected over time, where order carries information.

Dataset quality affects model accuracy, how well a model generalizes to unseen data, training efficiency, and the reliability of downstream decisions, which matters most in sensitive domains such as healthcare or finance.

**What Makes a Dataset 'Good'**

<table data-search="false"><thead><tr><th>Attribute</th><th>Description</th><th>Example</th></tr></thead><tbody><tr><td><code>Relevance</code></td><td>Data should relate directly to the task; unrelated data introduces noise and lowers performance.</td><td>Social media text is more useful for a sentiment analysis task than stock price data.</td></tr><tr><td><code>Completeness</code></td><td>Missing values should be minimal, since gaps can bias the model and skew predictions.</td><td>Imputation can fill gaps, but starting from a complete dataset is preferable.</td></tr><tr><td><code>Consistency</code></td><td>Format and structure should be uniform; inconsistencies cause errors during preprocessing and training.</td><td>Date fields should follow one format throughout, such as <code>YYYY-MM-DD</code>.</td></tr><tr><td><code>Quality</code></td><td>Data should be accurate and free of errors introduced during collection, entry, or transmission.</td><td>Validation and verification steps help confirm accuracy.</td></tr><tr><td><code>Representativeness</code></td><td>The dataset should reflect the population being modeled; an unrepresentative sample produces a biased model.</td><td>A facial recognition dataset needs diverse representation across ethnicity, age, and gender.</td></tr><tr><td><code>Balance</code></td><td>Classes should be reasonably balanced, since imbalance biases the model against minority classes.</td><td>Oversampling, undersampling, or synthetic data generation can rebalance a dataset.</td></tr><tr><td><code>Size</code></td><td>The dataset must be large enough to capture the problem's complexity, though larger datasets raise compute cost.</td><td>—</td></tr></tbody></table>

#### The Dataset

{% file src="../../../../.gitbook/assets/network_logs.csv" %}

The example dataset, `network_logs.csv`, is a Comma-Separated Values (CSV) file of network event log entries. Each record includes a source IP address, destination port, protocol, volume of data transferred, and a threat level, which supports simulating network scenarios for building and testing intrusion detection systems.

**Dataset Structure**

| Field               | Description                                                                                   |
| ------------------- | --------------------------------------------------------------------------------------------- |
| `log_id`            | Unique identifier for the log entry.                                                          |
| `source_ip`         | Source IP address associated with the event.                                                  |
| `destination_port`  | Destination port number used by the event.                                                    |
| `protocol`          | Network protocol involved (e.g., `TCP`, `TLS`, `SSH`).                                        |
| `bytes_transferred` | Total bytes transferred during the event.                                                     |
| `threat_level`      | Severity indicator: `0` = normal traffic, `1` = low-threat activity, `2` = high-threat event. |

**Challenges and Considerations**

* The dataset mixes numerical and categorical fields.
* Some columns contain missing or invalid entries that require cleaning.
* Certain numeric fields may hold non-numeric strings that need conversion or removal.
* The `threat_level` field contains unknown values (e.g., `?`, `-1`) that must be standardized before use.

#### Loading the Dataset

Loading the file into a [pandas](https://pandas.pydata.org/) `DataFrame`, a two-dimensional labeled data structure, enables consistent inspection, cleaning, encoding, and transformation.

```python
import pandas as pd

# Load the dataset
data = pd.read_csv("./network_logs.csv")
```

`pd.read_csv()` reads the file into a DataFrame named `data` for the steps that follow.

#### Exploring the Dataset

After loading, inspect structure, data types, and missing values before cleaning.

**Viewing Sample Entries**

```python
# Display the first few rows of the dataset
print(data.head())
```

`data.head()` shows the first rows of the DataFrame, useful for spotting unexpected column names, wrong data types, or irregular values early.

**Inspecting Data Structure and Types**

```python
# Get a summary of column data types and non-null counts
print(data.info())
```

`data.info()` reports the DataFrame's shape, column names, data types, and non-null counts per column, which flags columns with missing or unexpected data.

**Checking for Missing Values**

```python
# Identify columns with missing values
print(data.isnull().sum())
```

`data.isnull().sum()` returns a per-column count of missing values, which guides whether to impute, remove, or otherwise clean each field.

***

### Data Preprocessing

`Data preprocessing` converts raw data into a format suitable for machine learning algorithms, addressing inconsistencies, missing values, outliers, noise, and feature scaling to improve model accuracy, efficiency, and robustness. It generally covers four techniques:

* **Data Cleaning**: handling missing values, removing duplicates, and smoothing noisy data.
* **Data Transformation**: normalizing, encoding, scaling, and reducing data.
* **Data Integration**: merging and aggregating data from multiple sources.
* **Data Formatting**: converting data types and reshaping data structures.

#### Identifying Invalid Values

Beyond missing values, individual columns can hold invalid entries that require targeted checks before cleaning.

**Checking for Invalid IP Addresses**

A regular expression validates the `source_ip` field against the standard IPv4 format.

```python
import re

def is_valid_ip(ip):
    pattern = re.compile(r'^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$')
    return bool(pattern.match(ip))

# Flag rows with a malformed source IP
invalid_ips = data[~data['source_ip'].astype(str).apply(is_valid_ip)]
print(invalid_ips)
```

**Checking for Invalid Port Numbers**

`destination_port` values are validated against the valid port range of 0 to 65535.

```python
def is_valid_port(port):
    try:
        port = int(port)
        return 0 <= port <= 65535
    except ValueError:
        return False

# Flag rows with an out-of-range or non-numeric port
invalid_ports = data[~data['destination_port'].apply(is_valid_port)]
print(invalid_ports)
```

**Checking for Invalid Protocol Values**

`protocol` values are validated against a known allow-list.

```python
valid_protocols = ['TCP', 'TLS', 'SSH', 'POP3', 'DNS', 'HTTPS', 'SMTP', 'FTP', 'UDP', 'HTTP']

# Flag rows with an unrecognized protocol
invalid_protocols = data[~data['protocol'].isin(valid_protocols)]
print(invalid_protocols)
```

**Checking for Invalid Bytes Transferred**

`bytes_transferred` values are validated as numeric and non-negative.

```python
def is_valid_bytes(bytes):
    try:
        bytes = int(bytes)
        return bytes >= 0
    except ValueError:
        return False

# Flag rows with a non-numeric or negative byte count
invalid_bytes = data[~data['bytes_transferred'].apply(is_valid_bytes)]
print(invalid_bytes)
```

**Checking for Invalid Threat Levels**

`threat_level` values are validated against the expected 0 to 2 range.

```python
def is_valid_threat_level(threat_level):
    try:
        threat_level = int(threat_level)
        return 0 <= threat_level <= 2
    except ValueError:
        return False

# Flag rows with an out-of-range or non-numeric threat level
invalid_threat_levels = data[~data['threat_level'].apply(is_valid_threat_level)]
print(invalid_threat_levels)
```

#### Handling Invalid Entries

Invalid rows identified above can either be dropped or imputed, depending on how much data loss the analysis can tolerate.

**Dropping Invalid Entries**

Discarding invalid rows outright keeps the remaining dataset clean, at the cost of reduced sample size; this trades completeness for accuracy and works best when the dataset is large enough to absorb the loss.

```python
# errors='ignore' accounts for index overlap across the invalid-entry checks
data = data.drop(invalid_ips.index, errors='ignore')
data = data.drop(invalid_ports.index, errors='ignore')
data = data.drop(invalid_protocols.index, errors='ignore')
data = data.drop(invalid_bytes.index, errors='ignore')
data = data.drop(invalid_threat_levels.index, errors='ignore')

print(data.describe(include='all'))
```

In this example, dropping all flagged rows left 77 clean entries remaining.

**Imputing Missing Values**

`Imputing` replaces missing or invalid values with estimated ones instead of discarding them, preserving more of the original dataset for training and analysis.

First, standardize all invalid tokens (`MISSING_IP`, `INVALID_IP`, `STRING_PORT`, `UNUSED_PORT`, `NON_NUMERIC`, `?`) to `NaN` so downstream imputation can treat them uniformly, then coerce numeric columns and re-validate `source_ip`.

```python
import pandas as pd
import numpy as np
import re
from ipaddress import ip_address

df = pd.read_csv('network_logs.csv')

invalid_ips = ['INVALID_IP', 'MISSING_IP']
invalid_ports = ['STRING_PORT', 'UNUSED_PORT']
invalid_bytes = ['NON_NUMERIC', 'NEGATIVE']
invalid_threat = ['?']

df.replace(invalid_ips + invalid_ports + invalid_bytes + invalid_threat, np.nan, inplace=True)

df['destination_port'] = pd.to_numeric(df['destination_port'], errors='coerce')
df['bytes_transferred'] = pd.to_numeric(df['bytes_transferred'], errors='coerce')
df['threat_level'] = pd.to_numeric(df['threat_level'], errors='coerce')

def is_valid_ip(ip):
    pattern = re.compile(r'^((25[0-5]|2[0-4][0-9]|[01]?\d?\d)\.){3}(25[0-5]|2[0-4]\d|[01]?\d?\d)$')
    if pd.isna(ip) or not pattern.match(str(ip)):
        return np.nan
    return ip

df['source_ip'] = df['source_ip'].apply(is_valid_ip)
```

For numeric columns (`destination_port`, `bytes_transferred`, `threat_level`), the median fills gaps; for the categorical `protocol` column, the most frequent value fills gaps. This approach does not account for relationships between features.

```python
from sklearn.impute import SimpleImputer

numeric_cols = ['destination_port', 'bytes_transferred', 'threat_level']
categorical_cols = ['protocol']

num_imputer = SimpleImputer(strategy='median')
df[numeric_cols] = num_imputer.fit_transform(df[numeric_cols])

cat_imputer = SimpleImputer(strategy='most_frequent')
df[categorical_cols] = cat_imputer.fit_transform(df[categorical_cols])
```

K-Nearest Neighbors (KNN) imputation considers relationships between features to produce more contextually appropriate estimates.

```python
from sklearn.impute import KNNImputer

knn_imputer = KNNImputer(n_neighbors=5)
df[numeric_cols] = knn_imputer.fit_transform(df[numeric_cols])
```

Domain knowledge can refine the result further: assign a default value for any `source_ip` still missing, re-validate `protocol` against the known allow-list (falling back to the modal value), and clip `destination_port` to the valid range.

```python
valid_protocols = ['TCP', 'TLS', 'SSH', 'POP3', 'DNS', 'HTTPS', 'SMTP', 'FTP', 'UDP', 'HTTP']
df.loc[~df['protocol'].isin(valid_protocols), 'protocol'] = df['protocol'].mode()[0]

df['source_ip'] = df['source_ip'].fillna('0.0.0.0')
df['destination_port'] = df['destination_port'].clip(lower=0, upper=65535)
```

A final check of column distributions and categorical value sets confirms whether the cleaning and imputation steps produced a usable dataset, or whether the strategy needs adjustment.

```python
print(df.describe(include='all'))
```

***

### Data Transformation

`Data transformation` reshapes feature representation and distribution to make data suitable for machine learning models, converting categorical variables into numeric form and correcting skewed numerical distributions to improve model stability, interpretability, and predictive performance.

#### Encoding Categorical Features

`Encoding` converts categorical values into a numeric form that machine learning algorithms can process. The right method depends on cardinality and whether ordinal relationships should be implied.

| Method                                | Best For                                                           | Trade-off                                                                                                              |
| ------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `OneHotEncoder`                       | Low-cardinality features, avoids implying order between categories | Increases feature count as category count grows                                                                        |
| `LabelEncoder`                        | Quick integer encoding                                             | Can imply an unintended ordinal relationship between categories                                                        |
| `HashingEncoder` / frequency encoding | High-cardinality features                                          | Controls feature space size, but hashing can introduce collisions and frequency encoding loses exact category identity |

After encoding, verify the transformed features do not introduce artificial ordering.

**One-Hot Encoding**

`One-hot encoding` converts a categorical feature into a set of binary indicator columns, one per possible category value, where each column holds `1` if that row belongs to the category and `0` otherwise. This avoids a model misreading category labels as a numeric hierarchy, at the cost of adding one column per unique category value.

<figure><img src="../../../../.gitbook/assets/image (158).png" alt=""><figcaption></figcaption></figure>

The following applies one-hot encoding to the `protocol` field using [scikit-learn](https://scikit-learn.org/)'s `OneHotEncoder`:

```python
from sklearn.preprocessing import OneHotEncoder

encoder = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
encoded = encoder.fit_transform(df[['protocol']])

encoded_df = pd.DataFrame(encoded, columns=encoder.get_feature_names_out(['protocol']))
df = pd.concat([df.drop('protocol', axis=1), encoded_df], axis=1)
```

`fit_transform` produces one binary column per distinct protocol value, and the original `protocol` column is dropped in favor of these new columns.

#### Handling Skewed Data

A `skewed` feature has values clustered near one end of its range with a small number of extreme values stretching the distribution, which can degrade models that assume a more uniform or normal-like distribution or that are sensitive to outliers.

Applying a `log` transform compresses large values proportionally more than small ones, producing a more balanced distribution. `np.log1p` adds 1 before taking the logarithm so the transform stays defined at or near zero:

```python
import numpy as np

# Apply logarithmic transformation to a skewed feature to reduce its skewness
df["bytes_transferred"] = np.log1p(df["bytes_transferred"])  # Add 1 to avoid log(0)
```

<figure><img src="../../../../.gitbook/assets/image (159).png" alt=""><figcaption></figcaption></figure>

#### Data Splitting

`Data splitting` divides a dataset into training, validation, and test subsets so a model can be fit, tuned, and evaluated on progressively unseen data.

| Subset     | Purpose                                                                                     | Typical Share |
| ---------- | ------------------------------------------------------------------------------------------- | ------------- |
| Training   | Fits the model                                                                              | 60-80%        |
| Validation | Tunes hyperparameters and compares candidate models                                         | 10-20%        |
| Test       | Final evaluation after all tuning is complete, on data never seen during training or tuning | 10-20%        |

`train_test_split` from scikit-learn produces these subsets in two passes: an 80/20 split into training and test data, then a second split of the 80% training portion into 60% final training and 20% validation. The second split's `test_size=0.25` is relative to the already-reduced 80% subset (0.8 × 0.25 = 0.2, or 20% of the full dataset), not the original dataset.

```python
from sklearn.model_selection import train_test_split

# Separate features (X) and target (y)
X = df.drop("threat_level", axis=1)
y = df["threat_level"]

# Initial split: 80% training, 20% testing
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=1337)

# Second split: from the 80% training portion, allocate 60% for final training and 20% for validation
X_train, X_val, y_train, y_val = train_test_split(X_train, y_train, test_size=0.25, random_state=1337)
```

1. Fit the model on `X_train` and `y_train`.
2. Tune hyperparameters and compare models using `X_val` and `y_val`.
3. Evaluate final performance on the untouched `X_test` and `y_test`.

***

### Metrics for Evaluating a Model

Evaluation metrics quantify how closely a trained model's predictions match known ground-truth labels, and different metrics expose different failure modes.

#### Accuracy

`Accuracy` is the proportion of correct predictions out of all predictions made.

* Computed as `(true positives + true negatives) / all instances`.
* Measures overall correctness across both classes.
* Can be misleading under class imbalance.

In a spam filter where 1% of email is spam and 99% is legitimate, a model that labels every message as legitimate reaches 99% accuracy while catching zero spam. This illustrates why accuracy alone is insufficient on imbalanced data, and why it should be paired with precision, recall, or F1-score.

#### Precision

`Precision` measures how often instances the model labels positive are actually positive.

* Computed as `true positives / (true positives + false positives)`.
* Reflects the quality of positive predictions.
* High precision reduces false alarms.

In the same spam filter, if the model flags 100 messages as spam and 99 are genuinely spam, precision is high, which limits legitimate mail lost to the spam folder. High precision alone does not guarantee the model catches most spam; a model that rarely flags anything can still have high precision while missing most spam.

#### Recall

`Recall` measures how completely the model identifies all actual positive instances.

* Computed as `true positives / (true positives + false negatives)`.
* Reflects completeness of positive detection.
* High recall reduces the risk of missing critical cases.

A spam filter with high recall catches most spam messages, reducing what slips through undetected. A model with very high recall but low precision can push large amounts of legitimate mail into the spam folder in the process.

#### F1-Score

`F1-score` is the harmonic mean of precision and recall.

* Computed as `2 * (precision * recall) / (precision + recall)`.
* Balances precision and recall into a single score.
* Useful when class distribution is imbalanced.

For the spam filter, a strong F1-score indicates the model both limits legitimate mail lost to the spam folder (precision) and catches most spam (recall), rather than optimizing one at the expense of the other.

#### Additional Metrics

| Metric                                 | Measures                                                                                                            |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Specificity                            | How effectively the model identifies negative instances.                                                            |
| Area Under the Curve (AUC)             | The model's discriminative capability across classification thresholds, based on the ROC curve.                     |
| Matthews Correlation Coefficient (MCC) | Overall prediction quality on highly imbalanced datasets.                                                           |
| Confusion Matrix                       | Predictions plotted against true labels, giving a full breakdown of correct and incorrect classifications by class. |

#### Contextualizing Results

A single set of metric values should be checked against the following before being treated as a reliable signal of real-world performance:

* Whether the metrics hold consistently across different segments of the data.
* Whether the dataset reflects real-world conditions, including realistic class imbalance.
* Whether the cost of false positives versus false negatives has been accounted for.

High accuracy can occur simply because negative cases dominate the dataset, so precision and recall should be checked independently before treating a model as reliable.

| Operational Context         | Metric to Prioritize | Rationale                                                            |
| --------------------------- | -------------------- | -------------------------------------------------------------------- |
| Threat detection            | Recall               | Missing a genuine threat is costlier than an occasional false alarm. |
| Resource-constrained review | Precision            | Reduces analyst time spent chasing false alarms.                     |

***
