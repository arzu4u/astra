"""ASTRA analysis orchestrator."""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict

from astra.core.ingestion import ingest_artifact
from astra.core.pe_analyzer import PEAnalyzer
from astra.core.pdf_analyzer import PDFAnalyzer          # <-- new import
from astra.extractors.iocs import extract_iocs
from astra.extractors.strings import extract_strings
from astra.models.evidence import (
    AnalysisResult,
    AnalysisStatus,
    ArtifactType,
    Confidence,
    Finding,
    Severity,
)


def analyze_file(filepath: str) -> AnalysisResult:
    started = time.perf_counter()
    artifact = ingest_artifact(Path(filepath))
    coverage = {
        "ingestion": AnalysisStatus.COMPLETE,
        "identification": AnalysisStatus.COMPLETE,
        "fingerprinting": AnalysisStatus.COMPLETE,
        "strings": AnalysisStatus.COMPLETE,
        "iocs": AnalysisStatus.COMPLETE,
        "structure": AnalysisStatus.UNSUPPORTED,
        "metadata": AnalysisStatus.UNSUPPORTED,
        "capabilities": AnalysisStatus.UNSUPPORTED,
        "dynamic_behavior": AnalysisStatus.NOT_APPLICABLE,
        "online_reputation": AnalysisStatus.NOT_APPLICABLE,
    }
    findings = []
    capabilities = []
    structure: Dict[str, Any] = {}
    metadata: Dict[str, Any] = {}
    errors = []

    strings = extract_strings(Path(artifact.path))
    iocs = extract_iocs(strings)

    if artifact.type_mismatch:
        findings.append(
            Finding(
                id="ASTRA-GEN-0001",
                category="extension_type_mismatch",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description=f"Filename extension {artifact.extension!r} does not match detected type {artifact.detected_type.value!r}.",
            )
        )

    # ----- Format-specific dispatch -----
    if artifact.detected_type in {ArtifactType.PE32, ArtifactType.PE64}:
        pe_result = PEAnalyzer().analyze(artifact.path)
        if pe_result.get("error"):
            coverage["structure"] = AnalysisStatus.FAILED
            coverage["metadata"] = AnalysisStatus.FAILED
            coverage["capabilities"] = AnalysisStatus.FAILED
            errors.append(pe_result["error"])
        else:
            structure = pe_result["structure"]
            metadata = pe_result["metadata"]
            findings.extend(pe_result["findings"])
            capabilities = pe_result["capabilities"]
            coverage["structure"] = AnalysisStatus.COMPLETE
            coverage["metadata"] = AnalysisStatus.COMPLETE
            coverage["capabilities"] = AnalysisStatus.COMPLETE

    elif artifact.detected_type == ArtifactType.PDF:
        pdf_result = PDFAnalyzer().analyze(artifact.path)
        if pdf_result.get("errors"):
            # Still keep partial data if available
            structure = pdf_result.get("structure", {})
            metadata = pdf_result.get("metadata", {})
            findings.extend(pdf_result.get("findings", []))
            capabilities = pdf_result.get("capabilities", [])
            errors.extend(pdf_result["errors"])
            # Mark as partial if we got some data, otherwise failed
            if structure or metadata or findings or capabilities:
                coverage["structure"] = AnalysisStatus.PARTIAL
                coverage["metadata"] = AnalysisStatus.PARTIAL
                coverage["capabilities"] = AnalysisStatus.PARTIAL
            else:
                coverage["structure"] = AnalysisStatus.FAILED
                coverage["metadata"] = AnalysisStatus.FAILED
                coverage["capabilities"] = AnalysisStatus.FAILED
        else:
            structure = pdf_result.get("structure", {})
            metadata = pdf_result.get("metadata", {})
            findings.extend(pdf_result.get("findings", []))
            capabilities = pdf_result.get("capabilities", [])
            coverage["structure"] = AnalysisStatus.COMPLETE
            coverage["metadata"] = AnalysisStatus.COMPLETE
            coverage["capabilities"] = AnalysisStatus.COMPLETE

    else:
        errors.append(
            f"Deep format-specific analyzer not yet implemented for {artifact.detected_type.value}."
        )

    # ----- Determine overall status -----
    if any(value == AnalysisStatus.FAILED for value in coverage.values()):
        status = AnalysisStatus.PARTIAL
    elif artifact.detected_type in {ArtifactType.PE32, ArtifactType.PE64, ArtifactType.PDF}:
        status = AnalysisStatus.COMPLETE
    else:
        status = AnalysisStatus.PARTIAL

    return AnalysisResult(
        artifact=artifact,
        status=status,
        coverage=coverage,
        findings=findings,
        capabilities=capabilities,
        iocs=iocs,
        strings=strings,
        structure=structure,
        metadata=metadata,
        errors=errors,
        analysis_duration_ms=int((time.perf_counter() - started) * 1000),
    )