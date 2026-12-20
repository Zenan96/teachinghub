# Unit 1 Summary: Limits and Continuity (v2)

> **What changed in v2:** Added side-by-side removable vs. jump discontinuity diagnostic and piecewise boundary check.

## Core Definitions
- **Limit at a point:** A limit describes the value $L$ that $f(x)$ approaches as $x$ approaches $c$ from both sides, independent of $f(c)$.
- **Continuity at $x = c$:** Requires all three conditions:
  1. $f(c)$ is defined.
  2. $\lim_{x \to c} f(x)$ exists and is finite.
  3. $\lim_{x \to c} f(x) = f(c)$.

## Discontinuity Classification
| Type | Graphical Signature | Limit Behavior |
|---|---|---|
| **Removable (hole)** | Open circle at $x = c$ | Two-sided limit exists, but $f(c)$ is missing or displaced |
| **Jump** | Step break between branches | One-sided limits are finite but unequal ($\lim_{x \to c^-} f \ne \lim_{x \to c^+} f$) |
| **Infinite (asymptote)** | Vertical blow-up near $x = c$ | At least one side grows without bound |

## Class Discussion Check
- For a piecewise jump example at $x = 2$, evaluate the left-hand formula as $x \to 2^-$ and the right-hand formula as $x \to 2^+$ separately before comparing against $f(2)$.
