# Spam Classification

### Spam Classification

Spam detection classifies incoming messages as spam or legitimate based on their content, which matters for inbox usability and for blocking phishing delivery.

#### Naive Bayes for Spam Detection

The Naive Bayes classifier applies Bayes' Theorem, which computes the probability of a hypothesis given observed evidence, using known prior probabilities and observed feature likelihoods.

{% hint style="info" %}
This formula answers: given the words or features found in a message, what is the probability that it belongs to a given class (spam or not spam)? `P(A|B)` is the value being solved for; `P(B|A)` is how likely the observed features are within that class; `P(A)` is how common that class is overall; `P(B)` is how common those features are across all messages.
{% endhint %}

```
P(A|B) = (P(B|A) * P(A)) / P(B)
```

For spam detection, `A` is the hypothesis that a message is spam, and `B` is the set of observed features (words, phrases) in that message.

**Applying Bayes' Theorem to Spam Detection**

| Term                | Meaning                                                                                         |
| ------------------- | ----------------------------------------------------------------------------------------------- |
| `P(Spam\|Features)` | Probability a message is spam, given its observed features (the value being solved for).        |
| `P(Features\|Spam)` | Probability of observing these features in a message known to be spam (likelihood).             |
| `P(Spam)`           | Probability that any message is spam, independent of its features (prior).                      |
| `P(Features)`       | Probability of observing these features across all messages, spam or not (marginal likelihood). |

```
P(Spam|Features) = (P(Features|Spam) * P(Spam)) / P(Features)
```

**Simplifying with the Naive Independence Assumption**

{% hint style="info" %}
Naive Bayes assumes each feature contributes to the class probability independently of every other feature. This lets the joint likelihood of all features be computed as a simple product of each feature's individual likelihood, rather than requiring the (much harder to estimate) joint probability of all features occurring together.
{% endhint %}

```
P(Features|Spam) = P(feature1|Spam) * P(feature2|Spam) * ... * P(featureN|Spam)
P(Features|Not Spam) = P(feature1|Not Spam) * P(feature2|Not Spam) * ... * P(featureN|Not Spam)
```

The class with the higher resulting posterior probability, `P(Spam|Features)` versus `P(Not Spam|Features)`, is the predicted class.

**Worked Example**

Given a message with two observed features, `F1` and `F2`, and the following known probabilities:

| Quantity          | Value |
| ----------------- | ----- |
| `P(Spam)`         | 0.3   |
| `P(Not Spam)`     | 0.7   |
| `P(F1\|Spam)`     | 0.4   |
| `P(F2\|Spam)`     | 0.5   |
| `P(F1\|Not Spam)` | 0.2   |
| `P(F2\|Not Spam)` | 0.3   |

Applying the independence assumption to get each class likelihood:

```
P(F1, F2|Spam) = P(F1|Spam) * P(F2|Spam) = 0.4 * 0.5 = 0.2
P(F1, F2|Not Spam) = P(F1|Not Spam) * P(F2|Not Spam) = 0.2 * 0.3 = 0.06
```

The marginal likelihood `P(F1, F2)` is found via the law of total probability:

```
P(F1, F2) = P(F1, F2|Spam) * P(Spam) + P(F1, F2|Not Spam) * P(Not Spam)
          = (0.2 * 0.3) + (0.06 * 0.7)
          = 0.06 + 0.042
          = 0.102
```

Applying Bayes' Theorem to each class:

```
P(Spam|F1, F2) = (0.2 * 0.3) / 0.102 = 0.06 / 0.102 ≈ 0.588
P(Not Spam|F1, F2) = (0.06 * 0.7) / 0.102 = 0.042 / 0.102 ≈ 0.412
```

Since `P(Spam|F1, F2) > P(Not Spam|F1, F2)`, the message is classified as spam.

***

### The Spam Dataset

The [SMS Spam Collection](https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip) dataset is a public corpus of 5,574 text messages labeled `ham` (legitimate) or `spam` (unwanted), assembled from multiple sources including the Grumbletext website, the National University of Singapore (NUS) SMS Corpus, and a doctoral thesis collection, and is used here to build and evaluate a Bayesian spam filter.

#### Downloading the Dataset

```python
import requests
import zipfile
import io

# URL of the dataset
url = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
# Download the dataset
response = requests.get(url)
if response.status_code == 200:
    print("Download successful")
else:
    print("Failed to download the dataset")
```

`requests.get()` sends the HTTP request; `response.status_code == 200` confirms a successful download.

```python
# Extract the dataset
with zipfile.ZipFile(io.BytesIO(response.content)) as z:
    z.extractall("sms_spam_collection")
    print("Extraction successful")
```

`io.BytesIO(response.content)` wraps the downloaded binary data so `zipfile.ZipFile` can read it, and `extractall()` writes the archive contents to the `sms_spam_collection` directory.

```python
import os

# List the extracted files
extracted_files = os.listdir("sms_spam_collection")
print("Extracted files:", extracted_files)
```

`os.listdir()` confirms the `SMSSpamCollection` file is present after extraction.

#### Loading the Dataset

The dataset ships as a tab-separated values (TSV) file, loaded into a pandas DataFrame with `sep="\t"`; since the file has no header row, column names are supplied manually.

```python
import pandas as pd

# Load the dataset
df = pd.read_csv(
    "sms_spam_collection/SMSSpamCollection",
    sep="\t",
    header=None,
    names=["label", "message"],
)
```

```python
# Display basic information about the dataset
print("-------------------- HEAD --------------------")
print(df.head())
print("-------------------- DESCRIBE --------------------")
print(df.describe())
print("-------------------- INFO --------------------")
print(df.info())
```

| Method          | Purpose                                                                                                                                |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `df.head()`     | Shows the first rows of the DataFrame.                                                                                                 |
| `df.describe()` | Gives a statistical summary; for a mostly text-based dataset this is still useful for checking the distribution of the `label` column. |
| `df.info()`     | Reports non-null counts and data types per column.                                                                                     |

```python
# Check for missing values
print("Missing values:\n", df.isnull().sum())
```

`df.isnull().sum()` counts null entries per column to confirm completeness.

```python
# Check for duplicates
print("Duplicate entries:", df.duplicated().sum())

# Remove duplicates if any
df = df.drop_duplicates()
```

`df.duplicated()` flags repeated rows and `drop_duplicates()` removes them, since duplicate entries can skew downstream analysis.

***

### Preprocessing the Spam Dataset

Text preprocessing standardizes the text, reduces noise, and extracts meaningful features which improves training the Bayesian spam classifier by using the [NLTK](https://www.nltk.org/) library for tokenization, stop word removal, and stemming.

Required NLTK resources must be downloaded before processing: `punkt` and `punkt_tab` for tokenization, `stopwords` for filtering common non-informative words.

```python
import nltk

# Download the necessary NLTK data files
nltk.download("punkt")
nltk.download("punkt_tab")
nltk.download("stopwords")

print("=== BEFORE ANY PREPROCESSING ===") 
print(df.head(5))
```

#### Lowercasing the Text

Lowercasing normalizes case so the classifier treats identical words (e.g., "Free" and "free") as the same token, reducing vocabulary size.

```python
# Convert all message text to lowercase
df["message"] = df["message"].str.lower()
print("\n=== AFTER LOWERCASING ===")
print(df["message"].head(5))
```

#### Removing Punctuation and Numbers

Non-essential punctuation and digits are stripped, but `$` and `!` are kept since they can carry meaning in spam text (monetary amounts, emphasis).

```python
import re

# Remove non-essential punctuation and numbers, keep useful symbols like $ and !
df["message"] = df["message"].apply(lambda x: re.sub(r"[^a-z\s$!]", "", x))
print("\n=== AFTER REMOVING PUNCTUATION & NUMBERS (except $ and !) ===")
print(df["message"].head(5))
```

#### Tokenizing the Text

Tokenization splits each message into a list of individual word tokens, the unit that later steps (stop word removal, stemming) operate on.

```python
from nltk.tokenize import word_tokenize

# Split each message into individual tokens
df["message"] = df["message"].apply(word_tokenize)
print("\n=== AFTER TOKENIZATION ===")
print(df["message"].head(5))
```

#### Removing Stop Words

Stop words (e.g., "and", "the", "is") carry little classification signal; removing them shortens token lists and focuses the model on more informative words.

```python
from nltk.corpus import stopwords

# Define a set of English stop words and remove them from the tokens
stop_words = set(stopwords.words("english"))
df["message"] = df["message"].apply(lambda x: [word for word in x if word not in stop_words])
print("\n=== AFTER REMOVING STOP WORDS ===")
print(df["message"].head(5))
```

#### Stemming

Stemming reduces words to a common base form (e.g., "running" to "run"), consolidating different inflections of the same root and shrinking vocabulary size.

```python
from nltk.stem import PorterStemmer

# Stem each token to reduce words to their base form
stemmer = PorterStemmer()
df["message"] = df["message"].apply(lambda x: [stemmer.stem(word) for word in x])
print("\n=== AFTER STEMMING ===")
print(df["message"].head(5))
```

#### Joining Tokens Back into a Single String

Vectorization methods such as TF-IDF expect raw text strings rather than token lists, so tokens are rejoined with spaces before feature extraction.

```python
# Rejoin tokens into a single string for feature extraction
df["message"] = df["message"].apply(lambda x: " ".join(x))
print("\n=== AFTER JOINING TOKENS BACK INTO STRINGS ===")
print(df["message"].head(5))
```

***

### Feature Extraction

`Feature extraction` converts preprocessed SMS text into numerical vectors that a classifier can consume, since models operate on numbers rather than raw text; counts or frequencies of terms become the signal used to separate spam from ham.

#### Representing Text as Numerical Features

The `bag-of-words` model builds a vocabulary of unique terms across the dataset and represents each message as a vector of term counts, with each vector position corresponding to one vocabulary term.

Using only `unigrams` (single words) discards word order entirely, treating each message as an unordered collection of term frequencies. Adding `bigrams` (consecutive word pairs) restores a limited sense of local order: the bigram `free prize` can distinguish a message promising a reward from one that merely contains the word `free` in an unrelated context. Beyond this small window, sentence-level word order is still lost; `CountVectorizer` only captures the local patterns defined by the configured `ngram_range`.

#### Using CountVectorizer for the Bag-of-Words Approach

[`CountVectorizer`](https://scikit-learn.org/stable/modules/generated/sklearn.feature_extraction.text.CountVectorizer.html) from scikit-learn builds the term-count matrix: each row is a message, each column is a vocabulary term.

| Parameter            | Effect                                                                                                         |
| -------------------- | -------------------------------------------------------------------------------------------------------------- |
| `min_df=1`           | Minimum number of documents a term must appear in to be kept; raised higher in practice to drop rare terms.    |
| `max_df=0.9`         | Drops terms appearing in over 90% of documents, removing overly common words with little discriminative value. |
| `ngram_range=(1, 2)` | Includes both unigrams and bigrams in the vocabulary.                                                          |

```python
from sklearn.feature_extraction.text import CountVectorizer

# Initialize CountVectorizer with bigrams, min_df, and max_df to focus on relevant terms
vectorizer = CountVectorizer(min_df=1, max_df=0.9, ngram_range=(1, 2))

# Fit and transform the message column
X = vectorizer.fit_transform(df["message"])

# Labels (target variable)
y = df["label"].apply(lambda x: 1 if x == "spam" else 0)  # Converting labels to 1 and 0
```

`fit_transform` produces `X`, a numeric feature matrix ready for a classifier such as Naive Bayes.

**How CountVectorizer Works**

1. **Tokenization**: splits text into unigrams and, if `ngram_range` includes 2, bigrams.
2. **Vocabulary building**: applies `min_df` and `max_df` to drop terms that are too rare or too common.
3. **Vectorization**: maps each document to a count vector over the resulting vocabulary.

**Worked Example**

Given five short documents:

1. `the free prize is waiting for you`
2. `the spam message offers a free prize now`
3. `the spam filter might detect this`
4. `the important news says you won a free trip`
5. `the message truly is important`

With `ngram_range=(1, 1)`, `min_df=1`, `max_df=0.9`, the word `the` is dropped from the vocabulary because it appears in more than 90% of documents. On unigrams alone, documents 1 and 2 are indistinguishable on the terms `free` and `prize`, since both contain each exactly once; unigram counts alone cannot separate them.

Adding bigrams (`ngram_range=(1, 2)`) resolves this: document 1 contributes `prize is` and `is waiting` (from "prize is waiting"), while document 2 contributes `free prize` followed immediately by `prize now` (from "free prize now"). The resulting matrix:

| Document | free | prize | is | waiting | for | you | spam | message | offers | a | now | filter | might | detect | this | important | news | says | won | trip | truly | free prize | prize is | is waiting | waiting for | for you | spam message | message offers | offers a | a free | prize now | spam filter | filter might | might detect | detect this | important news | news says | says you | you won | won a | free trip | message truly | truly is | is important |
| -------- | ---- | ----- | -- | ------- | --- | --- | ---- | ------- | ------ | - | --- | ------ | ----- | ------ | ---- | --------- | ---- | ---- | --- | ---- | ----- | ---------- | -------- | ---------- | ----------- | ------- | ------------ | -------------- | -------- | ------ | --------- | ----------- | ------------ | ------------ | ----------- | -------------- | --------- | -------- | ------- | ----- | --------- | ------------- | -------- | ------------ |
| 1        | 1    | 1     | 1  | 1       | 1   | 1   | 0    | 0       | 0      | 0 | 0   | 0      | 0     | 0      | 0    | 0         | 0    | 0    | 0   | 0    | 0     | 1          | 1        | 1          | 1           | 1       | 0            | 0              | 0        | 0      | 0         | 0           | 0            | 0            | 0           | 0              | 0         | 0        | 0       | 0     | 0         | 0             | 0        | 0            |
| 2        | 1    | 1     | 0  | 0       | 0   | 0   | 1    | 1       | 1      | 1 | 1   | 0      | 0     | 0      | 0    | 0         | 0    | 0    | 0   | 0    | 0     | 1          | 0        | 0          | 0           | 0       | 1            | 1              | 1        | 1      | 1         | 0           | 0            | 0            | 0           | 0              | 0         | 0        | 0       | 0     | 0         | 0             | 0        | 0            |
| 3        | 0    | 0     | 0  | 0       | 0   | 0   | 1    | 0       | 0      | 0 | 0   | 1      | 1     | 1      | 0    | 0         | 0    | 0    | 0   | 0    | 0     | 0          | 0        | 0          | 0           | 0       | 0            | 0              | 0        | 0      | 0         | 1           | 1            | 1            | 1           | 0              | 0         | 0        | 0       | 0     | 0         | 0             | 0        | 0            |
| 4        | 1    | 0     | 0  | 0       | 0   | 1   | 0    | 0       | 0      | 1 | 0   | 0      | 0     | 0      | 1    | 1         | 1    | 1    | 1   | 0    | 0     | 0          | 0        | 0          | 0           | 0       | 0            | 0              | 0        | 1      | 0         | 0           | 0            | 0            | 0           | 1              | 1         | 1        | 1       | 1     | 1         | 0             | 0        | 0            |
| 5        | 0    | 0     | 1  | 0       | 0   | 0   | 0    | 1       | 0      | 0 | 0   | 0      | 0     | 0      | 1    | 0         | 0    | 0    | 0   | 0    | 1     | 0          | 0        | 0          | 0           | 0       | 0            | 0              | 0        | 0      | 0         | 0           | 0            | 0            | 0           | 0              | 0         | 0        | 0       | 0     | 0         | 1             | 1        | 1            |

***

### Training and Evaluation (Spam Detection)

#### Training

`Multinomial Naive Bayes` is trained for spam detection, well suited for text classification due to its probabilistic handling of sparse feature sets. A `Pipeline` chains vectorization and classification into a single unit so the same `CountVectorizer` transformation is applied consistently at both training and prediction time.

```python
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

# Build the pipeline by combining vectorization and classification
pipeline = Pipeline([
    ("vectorizer", vectorizer),
    ("classifier", MultinomialNB())
])
```

{% hint style="info" %}
`GridSearchCV` below searches over candidate values of `alpha`, a smoothing factor that keeps the classifier from assigning zero probability to words it did not see during training. It tries each candidate value, scores it with cross-validation, and keeps the value that produces the best F1-score.
{% endhint %}

```python
# Define the parameter grid for hyperparameter tuning
param_grid = {
    "classifier__alpha": [0.01, 0.1, 0.15, 0.2, 0.25, 0.5, 0.75, 1.0]
}

# Perform the grid search with 5-fold cross-validation and the F1-score as metric
grid_search = GridSearchCV(
    pipeline,
    param_grid,
    cv=5,
    scoring="f1"
)

# Fit the grid search on the full dataset
grid_search.fit(df["message"], y)

# Extract the best model identified by the grid search
best_model = grid_search.best_estimator_
print("Best model parameters:", grid_search.best_params_)
```

`GridSearchCV` selects the `alpha` value that yields the best cross-validated F1-score, balancing precision and recall.

#### Evaluation

<figure><img src="../../../../.gitbook/assets/image (151).png" alt=""><figcaption></figcaption></figure>

Evaluating the trained model on new, unseen SMS messages verifies how well it generalizes beyond the training data.

**Setting Up the Evaluation Messages**

A sample of new SMS messages spans promotional offers, routine communication, urgent alerts, reminders, and incentive-based spam.

```python
# Example SMS messages for evaluation
new_messages = [
    "Congratulations! You've won a $1000 Walmart gift card. Go to http://bit.ly/1234 to claim now.",
    "Hey, are we still meeting up for lunch today?",
    "Urgent! Your account has been compromised. Verify your details here: www.fakebank.com/verify",
    "Reminder: Your appointment is scheduled for tomorrow at 10am.",
    "FREE entry in a weekly competition to win an iPad. Just text WIN to 80085 now!",
]
```

**Preprocessing New Messages**

New messages must go through the same preprocessing steps used during training (lowercasing, stripping non-alphabetic characters except `$` and `!`, tokenizing, stop word removal, stemming) before they can be scored.

```python
import numpy as np
import re

# Preprocess function that mirrors the training-time preprocessing
def preprocess_message(message):
    message = message.lower()
    message = re.sub(r"[^a-z\s$!]", "", message)
    tokens = word_tokenize(message)
    tokens = [word for word in tokens if word not in stop_words]
    tokens = [stemmer.stem(word) for word in tokens]
    return " ".join(tokens)
```

```python
# Preprocess and vectorize messages
processed_messages = [preprocess_message(msg) for msg in new_messages]
```

**Vectorizing the Processed Messages**

The `CountVectorizer` fitted during training (`best_model.named_steps["vectorizer"]`) transforms the preprocessed text into the same feature space the classifier was trained on.

```python
# Transform preprocessed messages into feature vectors
X_new = best_model.named_steps["vectorizer"].transform(processed_messages)
```

**Making Predictions**

The trained `MultinomialNB` classifier (`best_model.named_steps["classifier"]`) returns both a predicted label and class probabilities for each message.

```python
# Predict with the trained classifier
predictions = best_model.named_steps["classifier"].predict(X_new)
prediction_probabilities = best_model.named_steps["classifier"].predict_proba(X_new)
```

**Displaying Predictions and Probabilities**

For each message, the output reports the original text, predicted label (`Spam` or `Not-Spam`), spam probability, and not-spam probability.

```python
# Display predictions and probabilities for each evaluated message
for i, msg in enumerate(new_messages):
    prediction = "Spam" if predictions[i] == 1 else "Not-Spam"
    spam_probability = prediction_probabilities[i][1]  # Probability of being spam
    ham_probability = prediction_probabilities[i][0]   # Probability of being not spam
    
    print(f"Message: {msg}")
    print(f"Prediction: {prediction}")
    print(f"Spam Probability: {spam_probability:.2f}")
    print(f"Not-Spam Probability: {ham_probability:.2f}")
    print("-" * 50)
```

```txt
Message: Congratulations! You've won a $1000 Walmart gift card. Go to http://bit.ly/1234 to claim now.
Prediction: Spam
Spam Probability: 1.00
Not-Spam Probability: 0.00
--------------------------------------------------
Message: Hey, are we still meeting up for lunch today?
Prediction: Not-Spam
Spam Probability: 0.00
Not-Spam Probability: 1.00
--------------------------------------------------
Message: Urgent! Your account has been compromised. Verify your details here: www.fakebank.com/verify
Prediction: Spam
Spam Probability: 0.94
Not-Spam Probability: 0.06
--------------------------------------------------
Message: Reminder: Your appointment is scheduled for tomorrow at 10am.
Prediction: Not-Spam
Spam Probability: 0.00
Not-Spam Probability: 1.00
--------------------------------------------------
Message: FREE entry in a weekly competition to win an iPad. Just text WIN to 80085 now!
Prediction: Spam
Spam Probability: 1.00
Not-Spam Probability: 0.00
--------------------------------------------------
```

#### Using joblib for Saving Models

[`joblib`](https://joblib.readthedocs.io/) serializes Python objects, including scikit-learn pipelines and NumPy arrays, to disk and deserializes them back into memory with the same trained state. Saving a trained model avoids retraining from scratch on every application restart, which reduces startup latency and computational cost in production.

```python
import joblib

# Save the trained model to a file for future use
model_filename = 'spam_detection_model.joblib'
joblib.dump(best_model, model_filename)

print(f"Model saved to {model_filename}")
```

```python
# Load the saved model
loaded_model = joblib.load(model_filename)

# Preprocess new messages before prediction
new_data_processed = [preprocess_message(msg) for msg in new_messages]

# Make predictions on the preprocessed data
predictions = loaded_model.predict(new_data_processed)
```

New data passed to a loaded model must go through the same `preprocess_message` steps used during training before prediction.

***
