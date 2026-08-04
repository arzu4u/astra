"""Fallback static analyzer for unsupported/unknown artifacts."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict


class GenericAnalyzer:
    """Provide honest baseline structure for otherwise unsupported artifacts."""

    def analyze(self, path: str) -> Dict[str, Any]:
        p = Path(path)

        try:
            data = p.read_bytes()
        except OSError as exc:
            return {"error": f"Generic analysis failed: {exc}"}

        head = data[:32]

        structure: Dict[str, Any] = {
            "format": "unknown",
            "header_hex": head.hex(),
            "contains_null_bytes": b"\x00" in data[:4096],
        }

        metadata = {
            "size_bytes": len(data),
            "suffix": p.suffix.lower(),
        }

        return {
            "structure": structure,
            "metadata": metadata,
            "capabilities": [],
            "findings": [],
        }
