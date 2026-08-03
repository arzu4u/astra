"""Optional local Ollama interpretation. Deterministic ASTRA analysis never depends on this."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict


def build_context(result: Dict[str, Any]) -> Dict[str, Any]:
    """Send selected evidence, not the entire raw artifact, to the small local model."""
    return {
        "artifact": result.get("artifact", {}),
        "coverage": result.get("coverage", {}),
        "findings": result.get("findings", [])[:30],
        "capabilities": result.get("capabilities", [])[:20],
        "iocs": {k: v[:30] for k, v in result.get("iocs", {}).items()},
        "important_structure": {
            "architecture": result.get("structure", {}).get("architecture"),
            "subsystem": result.get("structure", {}).get("subsystem"),
            "sections": result.get("structure", {}).get("sections", [])[:20],
        },
    }


def interpret(
    result: Dict[str, Any],
    model: str = "llama3.2:3b",
    base_url: str = "http://127.0.0.1:11434",
) -> str:
    context = build_context(result)
    prompt = (
        "You are ASTRA's local static-analysis interpreter. Use ONLY the supplied evidence. "
        "Do NOT attribute findings to specific threat actors, campaigns, or malware families – "
        "this is a static analysis only. "
        "Separate OBSERVED facts, INFERRED interpretations, and UNKNOWN/unverified behavior. "
        "Do not claim the file is safe or malicious solely from weak indicators. "
        "Prioritize the most important evidence and recommend the next static/security check.\n\n"
        + json.dumps(context, indent=2)
    )
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            body = json.loads(response.read().decode("utf-8"))
            return str(body.get("response", "")).strip()
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Ollama is unavailable or returned an invalid response: {exc}") from exc