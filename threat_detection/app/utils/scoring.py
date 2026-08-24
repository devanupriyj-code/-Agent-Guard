"""Scoring utilities shared by the threat detectors.

Scores are always in [0.0, 1.0]. The module deliberately does NOT make an
allow/block decision - that belongs to the Risk/Authorization module.
"""

from typing import Sequence

# A category counts as a detected threat when its score reaches this value.
THRESHOLD = 0.5


def blend_scores(weights: Sequence[float]) -> float:
    """
    Blend multiple category weights into a single score in [0, 1].

    Emphasizes the strongest signal while still rewarding corroboration from
    additional weaker signals: 0.7 * max + 0.3 * mean.
    """
    if not weights:
        return 0.0
    max_weight = max(weights)
    avg_weight = sum(weights) / len(weights)
    return min(1.0, max_weight * 0.7 + avg_weight * 0.3)


def clamp_score(value: float) -> float:
    """Clamp a raw score into the valid [0, 1] range and round to 2 decimals."""
    return round(max(0.0, min(1.0, float(value))), 2)