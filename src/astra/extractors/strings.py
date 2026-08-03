"""Safe ASCII and UTF-16LE string extraction."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(
    path: Path, max_strings: int = 5000, chunk_size: int = 1024 * 1024
) -> Dict[str, List[str]]:
    """Extract strings without loading the whole artifact into memory.

    A small overlap preserves strings that cross chunk boundaries.
    """
    ascii_values: List[str] = []
    utf16_values: List[str] = []
    overlap = b""
    overlap_size = 4096

    with path.open("rb") as handle:
        while len(ascii_values) < max_strings or len(utf16_values) < max_strings:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            data = overlap + chunk

            if len(ascii_values) < max_strings:
                remaining = max_strings - len(ascii_values)
                ascii_values.extend(
                    m.group().decode("ascii", "ignore")
                    for m in list(ASCII_RE.finditer(data))[:remaining]
                )

            if len(utf16_values) < max_strings:
                remaining = max_strings - len(utf16_values)
                utf16_values.extend(
                    m.group().decode("utf-16le", "ignore")
                    for m in list(UTF16_RE.finditer(data))[:remaining]
                )

            overlap = data[-overlap_size:]

    # Chunk overlap can duplicate boundary strings; preserve order while deduplicating.
    return {
        "ascii": list(dict.fromkeys(ascii_values))[:max_strings],
        "utf16le": list(dict.fromkeys(utf16_values))[:max_strings],
    }
