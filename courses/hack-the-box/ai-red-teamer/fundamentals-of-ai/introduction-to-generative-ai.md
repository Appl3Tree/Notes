# Introduction to Generative AI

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

<figure><img src="../../../../.gitbook/assets/image (147).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (148).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (149).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (150).png" alt=""><figcaption></figcaption></figure>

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
