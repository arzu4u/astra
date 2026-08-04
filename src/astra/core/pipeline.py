"""ASTRA analysis orchestrator."""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Optional

from astra.core.ingestion import ingest_artifact
from astra.core.pe_analyzer import PEAnalyzer
from astra.core.pdf_analyzer import PDFAnalyzer          # <-- new import
from astra.core.script_analyzer import ScriptAnalyzer
from astra.core.image_analyzer import ImageAnalyzer
from astra.core.generic_analyzer import GenericAnalyzer
from astra.extractors.iocs import extract_iocs, iocs_to_findings
from astra.extractors.patterns import scan_command_patterns
from astra.extractors.strings import extract_strings
from astra.models.evidence import (
    AnalysisResult,
    AnalysisStatus,
    ArtifactType,
    Confidence,
    Finding,
    Severity,
)

# Whole-file Shannon entropy above this is worth flagging as a static
# observation (consistent with packing/compression/encryption). It is
# explicitly NOT a malware signal on its own -- plenty of benign files
# (archives, media, already-compressed formats) are legitimately high
# entropy, and the finding description says so.
HIGH_ENTROPY_THRESHOLD = 7.5


def analyze_file(filepath: str, display_name: Optional[str] = None) -> AnalysisResult:
    started = time.perf_counter()
    artifact = ingest_artifact(Path(filepath), display_name=display_name)
    coverage = {
        "ingestion": AnalysisStatus.COMPLETE,
        "identification": AnalysisStatus.COMPLETE,
        "fingerprinting": AnalysisStatus.COMPLETE,
        "strings": AnalysisStatus.COMPLETE,
        "iocs": AnalysisStatus.COMPLETE,
        "entropy": AnalysisStatus.COMPLETE,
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

    # IOCs and suspicious command-line/LOLBin patterns are surfaced as
    # findings in their own right -- without this, a file whose only
    # signal is a malicious-looking URL or an encoded PowerShell
    # invocation produced zero findings and read as "clean".
    findings.extend(iocs_to_findings(iocs))
    findings.extend(scan_command_patterns(strings))

    if artifact.overall_entropy >= HIGH_ENTROPY_THRESHOLD:
        findings.append(
            Finding(
                id="ASTRA-GEN-ENTROPY-0001",
                category="high_entropy_file",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                description=(
                    f"Whole-file Shannon entropy is high ({artifact.overall_entropy:.2f}/8.0), "
                    "consistent with packed, compressed, or encrypted content. High entropy "
                    "alone is common in legitimate archives and media files and is not "
                    "evidence of malicious intent by itself."
                ),
                details={"entropy": artifact.overall_entropy},
                location="document",
                evidence_kind="observed",
            )
        )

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
            pdf_findings = pdf_result.get("findings", [])
            findings.extend(pdf_findings)
            capabilities = pdf_result.get("capabilities", [])
            errors.extend(pdf_result["errors"])
            if pdf_result.get("heuristic"):
                errors.append(
                    "PDF object structure could not be parsed; results for "
                    "structure/capabilities came from a lower-confidence raw "
                    "byte-token scan instead."
                )
            # Mark as partial if we got some data, otherwise failed
            if structure or metadata or pdf_findings or capabilities:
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

    elif artifact.detected_type == ArtifactType.SCRIPT:
        script_result = ScriptAnalyzer().analyze(artifact.path)

        if script_result.get("error"):
            errors.append(script_result["error"])
            coverage["structure"] = AnalysisStatus.FAILED
            coverage["metadata"] = AnalysisStatus.FAILED
            coverage["capabilities"] = AnalysisStatus.FAILED
        else:
            structure = script_result.get("structure", {})
            metadata = script_result.get("metadata", {})
            capabilities = script_result.get("capabilities", [])
            findings.extend(script_result.get("findings", []))

            coverage["structure"] = AnalysisStatus.COMPLETE
            coverage["metadata"] = AnalysisStatus.COMPLETE
            coverage["capabilities"] = AnalysisStatus.COMPLETE

    elif artifact.detected_type == ArtifactType.IMAGE:
        image_result = ImageAnalyzer().analyze(artifact.path)

        if image_result.get("error"):
            errors.append(image_result["error"])
            coverage["structure"] = AnalysisStatus.FAILED
            coverage["metadata"] = AnalysisStatus.FAILED
            coverage["capabilities"] = AnalysisStatus.NOT_APPLICABLE
        else:
            structure = image_result.get("structure", {})
            metadata = image_result.get("metadata", {})
            findings.extend(image_result.get("findings", []))

            coverage["structure"] = AnalysisStatus.COMPLETE
            coverage["metadata"] = AnalysisStatus.COMPLETE
            coverage["capabilities"] = AnalysisStatus.NOT_APPLICABLE

    elif artifact.detected_type in {ArtifactType.UNKNOWN, ArtifactType.TEXT}:
        generic_result = GenericAnalyzer().analyze(artifact.path)

        if generic_result.get("error"):
            errors.append(generic_result["error"])
            coverage["structure"] = AnalysisStatus.FAILED
            coverage["metadata"] = AnalysisStatus.FAILED
        else:
            structure = generic_result.get("structure", {})
            metadata = generic_result.get("metadata", {})

            coverage["structure"] = AnalysisStatus.PARTIAL
            coverage["metadata"] = AnalysisStatus.PARTIAL
            coverage["capabilities"] = AnalysisStatus.UNSUPPORTED

            errors.append(
                f"No dedicated analyzer for {artifact.detected_type.value}; "
                "generic static analysis was used."
            )

    else:
        errors.append(
            f"Deep format-specific analyzer not yet implemented for "
            f"{artifact.detected_type.value}."
        )

    # ----- Determine overall status -----
    # FAILED or PARTIAL coverage means the overall analysis cannot honestly
    # be labelled COMPLETE. UNSUPPORTED/NOT_APPLICABLE dimensions do not
    # automatically make an otherwise complete supported analysis partial.
    coverage_values = tuple(coverage.values())

    if any(
        value in {AnalysisStatus.FAILED, AnalysisStatus.PARTIAL}
        for value in coverage_values
    ):
        status = AnalysisStatus.PARTIAL
    elif artifact.detected_type in {
        ArtifactType.PE32,
        ArtifactType.PE64,
        ArtifactType.PDF,
        ArtifactType.SCRIPT,
        ArtifactType.IMAGE,
    }:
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