"""Entropy utilities."""

import math
from collections import Counter
from typing import List, Sequence


def calculate_entropy(data: bytes) -> float:
    """Return Shannon entropy for byte data on the 0..8 scale."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return entropy_from_counts(counts, len(data))


def entropy_from_counts(counts: Sequence[int], length: int) -> float:
    """Return Shannon entropy given precomputed byte-value counts.

    Lets callers accumulate counts across a streamed read (e.g. during
    hashing) instead of buffering the whole file to compute entropy.
    """
    if not length:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return entropy


class StreamingEntropy:
    """Accumulates a 256-bin byte histogram across chunks for whole-file entropy."""

    def __init__(self) -> None:
        self._counts: List[int] = [0] * 256
        self._length = 0

    def update(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._length += len(chunk)
        counts = self._counts
        for byte, n in Counter(chunk).items():
            counts[byte] += n

    def result(self) -> float:
        return entropy_from_counts(self._counts, self._length)
