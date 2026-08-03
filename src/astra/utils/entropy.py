"""Entropy utilities."""

import math


def calculate_entropy(data: bytes) -> float:
    """Return Shannon entropy for byte data on the 0..8 scale."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return entropy
