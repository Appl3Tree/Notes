# Network Anomaly Detection

### Network Anomaly Detection

`Anomaly detection` flags data points that deviate significantly from normal patterns; in a security context these deviations can indicate intrusions or other malicious activity. `Random forests`, ensembles of `decision trees`, handle complex, high-dimensional data well and are applicable to this detection task.

#### Random Forests

A `Random Forest` is an ensemble algorithm that builds multiple decision trees and aggregates their outputs: majority vote across trees for classification, average of tree outputs for regression. Combining multiple trees generally generalizes better than a single tree, reducing `overfitting` and holding up well in high-dimensional feature spaces.

1. **Bootstrapping**: multiple training subsets are drawn via sampling with replacement, each used to train a separate tree.
2. **Tree construction**: each tree considers a random subset of features at every split, which increases diversity between trees and reduces correlation among them.
3. **Voting**: classification uses majority vote across trees; regression averages tree predictions.

#### Random Forests for Anomaly Detection

For anomaly detection, a random forest is trained only on data representing normal conditions. New data points are then scored against this learned baseline, and points that fit poorly or produce low-confidence predictions are flagged as potential anomalies, useful for identifying suspicious network traffic.

#### NSL-KDD Dataset

The `NSL-KDD` dataset is a refined version of the original `KDD Cup 1999` dataset with redundant records removed and class imbalance corrected, commonly used as a benchmark for intrusion detection models. It provides balanced, labeled normal and malicious traffic, supporting both binary (normal vs. abnormal) and multi-class (specific attack type) classification.

#### Downloading the Dataset

```python
import requests, zipfile, io

# URL for the NSL-KDD dataset
url = "https://example.com/datasets/KDD_dataset.zip"

# Download the zip file and extract its contents
response = requests.get(url)
z = zipfile.ZipFile(io.BytesIO(response.content))
z.extractall('.')  # Extracts to the current directory
```

#### Loading the Dataset

**Importing Libraries**

```python
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
import seaborn as sns
import matplotlib.pyplot as plt
```

| Import                                | Role                                                   |
| ------------------------------------- | ------------------------------------------------------ |
| `numpy`, `pandas`                     | Data loading and cleaning.                             |
| `RandomForestClassifier`              | Anomaly detection algorithm.                           |
| `train_test_split`, `sklearn.metrics` | Model evaluation and validation.                       |
| `seaborn`, `matplotlib.pyplot`        | Visualizing distributions, relationships, and results. |

**Defining Column Names and File Path**

The NSL-KDD dataset ships without a header row, so column names must be assigned manually to match its predefined feature and label set.

```python
# Set the file path to the dataset
file_path = r'KDD+.txt'

# Define the column names corresponding to the NSL-KDD dataset
columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in', 
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations', 
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login', 'is_guest_login', 
    'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 
    'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count', 
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate', 
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate', 
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'attack', 'level'
]
```

The columns cover generic connection statistics (`duration`, `src_bytes`, `dst_bytes`), categorical fields (`protocol_type`, `service`), and labels (`attack`, `level`).

**Reading the Dataset into a DataFrame**

```python
# Read the combined NSL-KDD dataset into a DataFrame
df = pd.read_csv(file_path, names=columns)
```

```python
print(df.head())
```

`df.head()` gives an initial look at the loaded data before further inspection for missing values and data type mismatches.

***

### Preprocessing and Splitting the Dataset

#### Preprocessing the Dataset

Preparing the NSL-KDD dataset for a random forest anomaly detection model requires building classification targets, encoding categorical fields, and selecting the numeric features relevant to detecting abnormal traffic.

**Creating a Binary Classification Target**

A binary `attack_flag` column labels each row `0` for normal traffic and `1` for any attack type, reducing the problem to a simple normal-versus-attack classification.

```python
# Binary classification target
# Maps normal traffic to 0 and any type of attack to 1
df['attack_flag'] = df['attack'].apply(lambda a: 0 if a == 'normal' else 1)
```

Sample raw rows from the dataset, showing one `normal` and one attack-labeled (`neptune`) record:

```
0,tcp,ftp_data,SF,491,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,2,0.0,0.0,0.0,0.0,1.0,0.0,0.0,150,25,0.17,0.03,0.17,0.0,0.0,0.0,0.05,0.0,normal,20
0,tcp,private,S0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,123,6,1.0,1.0,0.0,0.0,0.05,0.07,0.0,255,26,0.1,0.05,0.0,0.0,1.0,1.0,0.0,0.0,neptune,19
```

**Creating the Multi-Class Classification Target**

A multi-class target adds granularity beyond normal/attack by grouping specific attack types into four categories:

| Category                | Label | Example Attacks    |
| ----------------------- | ----- | ------------------ |
| Normal                  | 0     | —                  |
| Denial of Service (DoS) | 1     | `neptune`, `smurf` |
| Probe                   | 2     | `satan`, `ipsweep` |
| Privilege Escalation    | 3     | `buffer_overflow`  |
| Access                  | 4     | `guess_passwd`     |

```python
# Multi-class classification target categories
dos_attacks = ['apache2', 'back', 'land', 'neptune', 'mailbomb', 'pod', 
               'processtable', 'smurf', 'teardrop', 'udpstorm', 'worm']
probe_attacks = ['ipsweep', 'mscan', 'nmap', 'portsweep', 'saint', 'satan']
privilege_attacks = ['buffer_overflow', 'loadmdoule', 'perl', 'ps', 
                     'rootkit', 'sqlattack', 'xterm']
access_attacks = ['ftp_write', 'guess_passwd', 'http_tunnel', 'imap', 
                  'multihop', 'named', 'phf', 'sendmail', 'snmpgetattack', 
                  'snmpguess', 'spy', 'warezclient', 'warezmaster', 
                  'xclock', 'xsnoop']

def map_attack(attack):
    if attack in dos_attacks:
        return 1
    elif attack in probe_attacks:
        return 2
    elif attack in privilege_attacks:
        return 3
    elif attack in access_attacks:
        return 4
    else:
        return 0

# Assign multi-class category to each row
df['attack_map'] = df['attack'].apply(map_attack)
```

**Encoding Categorical Variables**

`protocol_type` (e.g., `tcp`, `udp`) and `service` (e.g., `http`, `ftp`) are categorical and must be converted to numeric form. `pd.get_dummies` one-hot encodes both fields into binary indicator columns, avoiding any implied ordinal relationship between category values.

```python
# Encoding categorical variables
features_to_encode = ['protocol_type', 'service']
encoded = pd.get_dummies(df[features_to_encode])
```

**Selecting Numeric Features**

Numeric fields spanning raw volume metrics (`duration`, `src_bytes`, `dst_bytes`) and derived statistical rates (`serror_rate`, `dst_host_srv_diff_host_rate`) are retained to give the model both direct traffic volume and session-level behavioral signals.

```python
# Numeric features that capture various statistical properties of the traffic
numeric_features = [
    'duration', 'src_bytes', 'dst_bytes', 'wrong_fragment', 'urgent', 'hot', 
    'num_failed_logins', 'num_compromised', 'root_shell', 'su_attempted', 
    'num_root', 'num_file_creations', 'num_shells', 'num_access_files', 
    'num_outbound_cmds', 'count', 'srv_count', 'serror_rate', 
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count', 
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate', 
    'dst_host_serror_rate', 'dst_host_srv_serror_rate', 'dst_host_rerror_rate', 
    'dst_host_srv_rerror_rate'
]
```

**Preparing the Dataset**

The encoded categorical columns and selected numeric features are joined into a single `train_set` DataFrame, with the multi-class target stored separately as `multi_y`.

```python
# Combine encoded categorical variables and numeric features
train_set = encoded.join(df[numeric_features])

# Multi-class target variable
multi_y = df['attack_map']
```

#### Splitting the Dataset

**Splitting Data into Training and Test Sets**

```python
# Split data into training and test sets for multi-class classification
train_X, test_X, train_y, test_y = train_test_split(train_set, multi_y, test_size=0.2, random_state=1337)
```

**Creating a Validation Set from the Training Data**

```python
# Further split the training set into separate training and validation sets
multi_train_X, multi_val_X, multi_train_y, multi_val_y = train_test_split(train_X, train_y, test_size=0.3, random_state=1337)
```

**Final Split Variables**

| Variable Pair                    | Purpose                                           |
| -------------------------------- | ------------------------------------------------- |
| `train_X`, `train_y`             | Core training set.                                |
| `test_X`, `test_y`               | Reserved for final performance evaluation.        |
| `multi_train_X`, `multi_train_y` | Training subset used to fit the model.            |
| `multi_val_X`, `multi_val_y`     | Validation subset used for hyperparameter tuning. |

***

### Training and Evaluation (Network Anomaly Detection)

A random forest model is trained on the NSL-KDD dataset for multi-class classification, assigning network traffic to a specific attack category or to normal traffic.

#### Training the Model

```python
# Train RandomForest model for multi-class classification
rf_model_multi = RandomForestClassifier(random_state=1337)
rf_model_multi.fit(multi_train_X, multi_train_y)
```

`RandomForestClassifier(random_state=1337)` fixes the random seed for reproducibility; `fit` trains the model on `multi_train_X` and `multi_train_y`.

#### Evaluating the Model on the Validation Set

```python
# Predict and evaluate the model on the validation set
multi_predictions = rf_model_multi.predict(multi_val_X)
accuracy = accuracy_score(multi_val_y, multi_predictions)
precision = precision_score(multi_val_y, multi_predictions, average='weighted')
recall = recall_score(multi_val_y, multi_predictions, average='weighted')
f1 = f1_score(multi_val_y, multi_predictions, average='weighted')
print(f"Validation Set Evaluation:")
print(f"Accuracy: {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall: {recall:.4f}")
print(f"F1-Score: {f1:.4f}")

# Confusion Matrix for Validation Set
conf_matrix = confusion_matrix(multi_val_y, multi_predictions)
class_labels = ['Normal', 'DoS', 'Probe', 'Privilege', 'Access']
sns.heatmap(conf_matrix, annot=True, fmt='d', cmap='Blues',
            xticklabels=class_labels,
            yticklabels=class_labels)
plt.title('Network Anomaly Detection - Validation Set')
plt.xlabel('Predicted')
plt.ylabel('Actual')
plt.show()

# Classification Report for Validation Set
print("Classification Report for Validation Set:")
print(classification_report(multi_val_y, multi_predictions, target_names=class_labels))
```

| Metric    | Definition                                                     |
| --------- | -------------------------------------------------------------- |
| Accuracy  | Proportion of correctly classified instances.                  |
| Precision | Ratio of true positive predictions to all predicted positives. |
| Recall    | Ratio of true positive predictions to all actual positives.    |
| F1-Score  | Harmonic mean of precision and recall.                         |

`confusion_matrix` breaks predictions down by true positives, true negatives, false positives, and false negatives per class; `classification_report` reports precision, recall, F1-score, and support per class.

#### Testing the Model on the Test Set

<figure><img src="../../../../.gitbook/assets/image (160).png" alt=""><figcaption></figcaption></figure>

```python
# Final evaluation on the test set
test_multi_predictions = rf_model_multi.predict(test_X)
test_accuracy = accuracy_score(test_y, test_multi_predictions)
test_precision = precision_score(test_y, test_multi_predictions, average='weighted')
test_recall = recall_score(test_y, test_multi_predictions, average='weighted')
test_f1 = f1_score(test_y, test_multi_predictions, average='weighted')
print("\nTest Set Evaluation:")
print(f"Accuracy: {test_accuracy:.4f}")
print(f"Precision: {test_precision:.4f}")
print(f"Recall: {test_recall:.4f}")
print(f"F1-Score: {test_f1:.4f}")

# Confusion Matrix for Test Set
test_conf_matrix = confusion_matrix(test_y, test_multi_predictions)
sns.heatmap(test_conf_matrix, annot=True, fmt='d', cmap='Blues',
            xticklabels=class_labels,
            yticklabels=class_labels)
plt.title('Network Anomaly Detection')
plt.xlabel('Predicted')
plt.ylabel('Actual')
plt.show()

# Classification Report for Test Set
print("Classification Report for Test Set:")
print(classification_report(test_y, test_multi_predictions, target_names=class_labels))
```

The test set evaluation repeats the same accuracy, precision, recall, F1-score, confusion matrix, and classification report steps used on the validation set, but against `test_X` and `test_y`, data the model has not seen during training or tuning, to give a final, unbiased performance estimate.

#### Saving the Model

```python
import joblib

# Save the trained model to a file
model_filename = 'network_anomaly_detection_model.joblib'
joblib.dump(rf_model_multi, model_filename)

print(f"Model saved to {model_filename}")
```

***
