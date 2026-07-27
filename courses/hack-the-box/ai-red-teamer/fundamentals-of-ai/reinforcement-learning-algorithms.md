# Reinforcement Learning Algorithms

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

<figure><img src="../../../../.gitbook/assets/image (124).png" alt=""><figcaption></figcaption></figure>

1. **Initialization:** Populate the Q-table with arbitrary starting values (commonly zero) or prior knowledge if available.
2. **Choose an action:** Select an action from the current state, balancing exploration and exploitation.
3. **Take action and observe:** Execute the action, observe the resulting state and reward.
4. **Update Q-value:** Apply the update rule using the observed reward and the best value from the new state.
5. **Update state:** Set the current state to the new state.
6. **Iterate:** Repeat steps 2 to 5 until Q-values converge or a stopping condition (iteration cap, time limit) is reached.

#### Exploration-Exploitation Trade-off

<figure><img src="../../../../.gitbook/assets/image (125).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (126).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (127).png" alt=""><figcaption></figcaption></figure>

| Property       | SARSA (on-policy)                                                | Q-learning (off-policy)                                                                         |
| -------------- | ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Update target  | Q-value of the action actually taken in `s'`                     | Maximum Q-value over all actions in `s'`                                                        |
| Value learned  | Value of the current policy, including exploration               | Value of the optimal policy, independent of current behavior                                    |
| Risk tolerance | More conservative, avoids actions that could lead to instability | More exploratory, can converge to optimal policy faster in some cases                           |
| Data source    | Learns only from the policy being executed                       | Can learn from data generated by a different policy                                             |
| Suitability    | Preferred when safety and stability matter during learning       | Preferred when sample efficiency toward the optimal policy matters more than in-training safety |

<figure><img src="../../../../.gitbook/assets/image (128).png" alt=""><figcaption></figcaption></figure>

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

<figure><img src="../../../../.gitbook/assets/image (129).png" alt=""><figcaption><p>Epsilon-greedy</p></figcaption></figure>

<figure><img src="../../../../.gitbook/assets/image (131).png" alt=""><figcaption><p>Softmax</p></figcaption></figure>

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
