"""Optional local Ollama interpretation.

ASTRA's deterministic analysis is authoritative.
The local LLM receives only a compact evidence summary and never
participates in primary artifact analysis.
"""

from __future__ import annotations

import json
import os
import socket
import urllib.error
import urllib.request
from typing import Any, Dict


DEFAULT_OLLAMA_TIMEOUT = 240
DEFAULT_NUM_PREDICT = 220


def _compact_artifact(artifact: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only fields useful to interpretation."""
    wanted = (
        "name",
        "size_bytes",
        "sha256",
        "detected_type",
        "mime_type",
        "extension",
        "type_mismatch",
        "overall_entropy",
    )

    return {
        key: artifact.get(key)
        for key in wanted
        if artifact.get(key) is not None
    }


def _compact_structure(
    artifact_type: str,
    structure: Dict[str, Any],
) -> Dict[str, Any]:
    """Select useful structural evidence according to artifact type."""

    if artifact_type in {"pe32", "pe64", "elf", "macho"}:
        keys = (
            "architecture",
            "subsystem",
            "entry_point",
            "sections",
            "imports",
        )

    elif artifact_type == "pdf":
        keys = (
            "page_count",
            "encrypted",
            "javascript",
            "embedded_files",
            "objects",
        )

    elif artifact_type == "script":
        keys = (
            "line_count",
            "non_empty_lines",
            "functions",
            "imports_or_sources",
            "shebang",
        )

    elif artifact_type == "image":
        keys = (
            "format",
            "signature_valid",
            "chunk_count",
            "has_iend",
            "chunks",
        )

    else:
        keys = (
            "format",
            "header_hex",
            "contains_null_bytes",
        )

    compact: Dict[str, Any] = {}

    for key in keys:
        value = structure.get(key)

        if value in (None, "", [], {}):
            continue

        # Avoid sending huge arrays to a small local model.
        if isinstance(value, list):
            value = value[:8]

        compact[key] = value

    return compact


def _compact_metadata(metadata: Dict[str, Any]) -> Dict[str, Any]:
    """Limit metadata to a small number of useful fields."""
    compact: Dict[str, Any] = {}

    for key, value in list(metadata.items())[:12]:
        if value not in (None, "", [], {}):
            compact[key] = value

    return compact


def build_context(result: Dict[str, Any]) -> Dict[str, Any]:
    """Build a small, artifact-aware evidence packet for the local model."""

    artifact = result.get("artifact", {}) or {}
    structure = result.get("structure", {}) or {}
    metadata = result.get("metadata", {}) or {}

    artifact_type = str(
        artifact.get("detected_type", "unknown")
    ).lower()

    findings = result.get("findings", []) or []
    capabilities = result.get("capabilities", []) or []
    iocs = result.get("iocs", {}) or {}

    compact_iocs = {}

    for key, values in iocs.items():
        if values:
            compact_iocs[key] = values[:8]

    return {
        "artifact": _compact_artifact(artifact),

        "analysis_status": result.get("status"),

        "coverage": result.get("coverage", {}),

        # Most important evidence only.
        "findings": findings[:10],

        "capabilities": capabilities[:8],

        "iocs": compact_iocs,

        "structure": _compact_structure(
            artifact_type,
            structure,
        ),

        "metadata": _compact_metadata(metadata),

        "analysis_errors": (result.get("errors", []) or [])[:5],
    }


def _get_timeout() -> int:
    raw = os.getenv(
        "ASTRA_OLLAMA_TIMEOUT",
        str(DEFAULT_OLLAMA_TIMEOUT),
    )

    try:
        timeout = int(raw)
    except ValueError:
        return DEFAULT_OLLAMA_TIMEOUT

    return max(10, timeout)


def _get_num_predict() -> int:
    raw = os.getenv(
        "ASTRA_OLLAMA_NUM_PREDICT",
        str(DEFAULT_NUM_PREDICT),
    )

    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_NUM_PREDICT

    return max(64, min(value, 512))


def interpret(
    result: Dict[str, Any],
    model: str = "phi3.5:latest",
    base_url: str = "http://127.0.0.1:11434",
) -> str:

    context = build_context(result)

    prompt = (
        "You are ASTRA's local static-analysis interpreter.\n"
        "Use ONLY the evidence below.\n"
        "Do not invent behavior.\n"
        "Do not identify malware families or threat actors.\n"
        "Do not declare the artifact safe or malicious from weak evidence.\n\n"

        "Respond briefly using exactly these sections:\n"
        "OBSERVED:\n"
        "INFERRED:\n"
        "UNKNOWN:\n"
        "NEXT CHECK:\n\n"

        "Keep the entire response concise.\n\n"
        "EVIDENCE:\n"
        + json.dumps(
            context,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    )

    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,

            # Keep the model loaded between analyses where possible.
            "keep_alive": "10m",

            "options": {
                # Low randomness is appropriate for evidence interpretation.
                "temperature": 0.1,

                # Prevent small local models from producing essays.
                "num_predict": _get_num_predict(),
            },
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    timeout = _get_timeout()

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout,
        ) as response:
            raw_body = response.read().decode("utf-8")

    except (TimeoutError, socket.timeout) as exc:
        raise RuntimeError(
            f"Ollama model '{model}' exceeded ASTRA's "
            f"{timeout}-second inference timeout."
        ) from exc

    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode(
                "utf-8",
                errors="replace",
            )
        except Exception:
            detail = str(exc)

        raise RuntimeError(
            f"Ollama returned HTTP {exc.code}: {detail}"
        ) from exc

    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Cannot connect to Ollama at {base_url}. "
            "Check that Ollama is running."
        ) from exc

    try:
        body = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Ollama returned invalid JSON."
        ) from exc

    response_text = str(
        body.get("response", "")
    ).strip()

    if not response_text:
        raise RuntimeError(
            f"Ollama model '{model}' returned an empty response."
        )

    return response_text
