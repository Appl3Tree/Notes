# Introduction to Deep Learning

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

<figure><img src="../../../../.gitbook/assets/image (139).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (140).png" alt=""><figcaption></figcaption></figure>

A neural network with multiple layers, also called a Multi-Layer Perceptron (MLP), overcomes the linear-separability limits of a single-layer perceptron by combining an input layer, one or more hidden layers, and an output layer.

#### Neurons

A neuron receives inputs, applies weights and a bias, then passes the result through an activation function to produce an output. Unlike a perceptron's step function, a neuron can use continuous activation functions (sigmoid, ReLU, tanh), which lets it model non-linear relationships and produce continuous outputs.

#### Input Layer

<figure><img src="../../../../.gitbook/assets/image (141).png" alt=""><figcaption></figcaption></figure>

The input layer is the network's entry point; each neuron corresponds to one feature of the input data. It forwards the raw feature values to the first hidden layer without transformation.

#### Hidden Layers

<figure><img src="../../../../.gitbook/assets/image (142).png" alt=""><figcaption></figcaption></figure>

Each neuron in a hidden layer:

1. Receives input from every neuron in the previous layer.
2. Computes a weighted sum of those inputs.
3. Adds a bias term to the sum.
4. Applies an activation function to the result, then passes the output forward to the next layer.

Stacking multiple hidden layers lets the network learn increasingly abstract representations: earlier layers tend to learn simple features, later layers combine those into more complex ones.

#### Output Layer

<figure><img src="../../../../.gitbook/assets/image (143).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (144).png" alt=""><figcaption></figcaption></figure>

Backpropagation calculates the gradient of the loss function with respect to each weight and bias by propagating the error signal backward through the network, starting at the output layer.

1. **Forward pass:** input data is fed through the network to produce an output.
2. **Calculate error:** a loss function measures the difference between the predicted and actual target values.
3. **Backward pass:** the error signal propagates back through the network; the gradient of the loss with respect to each layer's weights and biases is computed using the calculus chain rule.
4. **Update weights and biases:** parameters are adjusted to reduce error, typically via gradient descent.

**Gradient Descent**

<figure><img src="../../../../.gitbook/assets/image (145).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (146).png" alt=""><figcaption></figcaption></figure>

A feature map is the output of a single convolutional filter, indicating where and how strongly a specific pattern appears in the input. Filter weights are learned during training, refining detection of increasingly complex visual elements as more data is seen.

| Depth               | Feature Level                     | Example                                           |
| ------------------- | --------------------------------- | ------------------------------------------------- |
| Initial layers      | Low-level (edges, blobs)          | Detecting vertical or horizontal edges            |
| Intermediate layers | Combined patterns                 | Identifying corners from combined edge detections |
| Deeper layers       | High-level (shapes, object parts) | Recognizing wheels, windows, or full objects      |

<figure><img src="../../../../.gitbook/assets/image (132).png" alt=""><figcaption></figcaption></figure>

For a handwritten digit classification task, the first convolutional layer isolates edge and border transitions forming the digit's outline. The second convolutional layer combines those edges into interior structural detail, such as continuous curves, building a progressively richer representation before deeper layers assemble full shape recognition.

<figure><img src="../../../../.gitbook/assets/image (133).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../.gitbook/assets/image (134).png" alt=""><figcaption></figcaption></figure>

#### Image Recognition Workflow

<figure><img src="../../../../.gitbook/assets/image (135).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (136).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (137).png" alt=""><figcaption></figcaption></figure>

Long Short-Term Memory (LSTM) and Gated Recurrent Unit (GRU) architectures introduce gating mechanisms to mitigate the vanishing gradient problem by controlling what information persists across time steps.

| Architecture | Gate Count | Gates                 | Mechanism                                                                                                                                                                                                    |
| ------------ | ---------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| LSTM         | 3          | Input, Forget, Output | Input gate controls new information entering the memory cell; forget gate controls how much existing cell content is retained or discarded; output gate controls what the cell exposes to the next time step |
| GRU          | 2          | Update, Reset         | Update gate controls how much of the previous hidden state is retained; reset gate controls how much of the previous hidden state is combined with the current input                                         |

<figure><img src="../../../../.gitbook/assets/image (138).png" alt=""><figcaption></figcaption></figure>

GRUs achieve comparable performance to LSTMs in many tasks with lower computational cost due to having fewer gates.

#### Bidirectional RNNs

A bidirectional RNN runs two RNNs over the same sequence, one processing left to right and one right to left, then combines their hidden states at each time step. This gives each position access to both past and future context, which improves performance on tasks where the full sequence is available at inference time, such as natural language processing.

***
