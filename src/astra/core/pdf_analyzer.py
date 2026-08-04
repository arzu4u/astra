"""PDF structure and security analysis using pypdf (no execution)."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import pypdf
from pypdf.generic import IndirectObject

from astra.models.evidence import Capability, Confidence, Finding, Severity

# Raw-token fallback: matched directly against file bytes when pypdf cannot
# build a structured object tree (missing/garbage xref, truncated file,
# hand-crafted anti-parser PDFs). Broken structure is itself a common evasion
# technique against naive parsers, so failing to parse must not mean failing
# to look — it means falling back to a coarser, lower-confidence scan.
RAW_TOKEN_PATTERNS: List[tuple] = [
    ("open_action", rb"/OpenAction", "OpenAction token"),
    ("javascript", rb"/JavaScript|/JS\b", "JavaScript token"),
    ("launch_action", rb"/Launch\b", "Launch action token"),
    ("embedded_file", rb"/EmbeddedFile", "EmbeddedFile token"),
    ("additional_actions", rb"/AA\b", "Additional-actions (/AA) token"),
    ("rich_media", rb"/RichMedia", "RichMedia (Flash/embedded-object) token"),
    ("xfa_form", rb"/XFA\b", "XFA form token"),
    ("object_stream", rb"/ObjStm\b", "Compressed object stream (/ObjStm) token"),
]
RAW_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,500})\)")


class PDFAnalyzer:
    """Static PDF analyzer. Extracts metadata, structure, and suspicious actions."""

    def analyze(self, filepath: str) -> Dict[str, Any]:
        """
        Return a dict with:
          - findings: List[Finding]
          - capabilities: List[Capability]
          - metadata: dict
          - structure: dict (page_count, is_encrypted)
          - errors: list
          - heuristic: bool  (True when results came from the raw-token
            fallback rather than a full structured parse)
        """
        findings: List[Finding] = []
        capabilities: List[Capability] = []
        metadata: Dict[str, Any] = {}
        structure: Dict[str, Any] = {}
        errors: List[str] = []

        try:
            data = Path(filepath).read_bytes()
        except OSError as e:
            errors.append(f"Failed to read PDF file: {e}")
            return {
                "findings": findings,
                "capabilities": capabilities,
                "metadata": metadata,
                "structure": structure,
                "errors": errors,
                "heuristic": False,
            }

        try:
            # Read into memory once and hand pypdf a BytesIO, rather than a
            # file handle scoped to a `with` block. pypdf.PdfReader reads
            # objects lazily on first access (metadata, pages, trailer...),
            # so a reader backed by an already-closed file handle can raise
            # mid-analysis on a perfectly well-formed PDF. A BytesIO buffer
            # stays valid for the reader's whole lifetime.
            reader = pypdf.PdfReader(io.BytesIO(data))

            # ----- Metadata -----
            info = reader.metadata
            if info:
                metadata = {
                    "title": info.get("/Title", ""),
                    "author": info.get("/Author", ""),
                    "creator": info.get("/Creator", ""),
                    "producer": info.get("/Producer", ""),
                    "creation_date": str(info.get("/CreationDate", "")),
                    "mod_date": str(info.get("/ModDate", "")),
                }

            # ----- Structural info -----
            structure = {
                "page_count": len(reader.pages),
                "is_encrypted": reader.is_encrypted,
                "metadata": metadata,
            }

            # ----- Traverse all objects to find suspicious actions -----
            catalog = reader.trailer.get("/Root", {})
            has_open_action = False
            has_js = False
            has_launch = False
            uri_actions: List[str] = []
            embedded_files: List[str] = []

            # Helper to traverse nested dictionaries/lists, resolving
            # indirect references (the normal way PDF objects link to each
            # other — most /Names, /AA, and action dictionaries are reached
            # this way, not as inline values).
            visited_refs: set = set()

            def traverse(obj, path=""):
                if isinstance(obj, IndirectObject):
                    ref_key = (obj.idnum, obj.generation)
                    if ref_key in visited_refs:
                        return
                    visited_refs.add(ref_key)
                    try:
                        obj = obj.get_object()
                    except Exception:
                        return
                if isinstance(obj, dict):
                    # Check keys
                    if "/OpenAction" in obj:
                        nonlocal has_open_action
                        has_open_action = True
                    if "/JavaScript" in obj or "/JS" in obj:
                        nonlocal has_js
                        has_js = True
                    if "/Launch" in obj:
                        nonlocal has_launch
                        has_launch = True
                    if "/URI" in obj and isinstance(obj["/URI"], str):
                        uri_actions.append(obj["/URI"])
                    if "/EmbeddedFile" in obj:
                        # Simplified: we just note presence
                        name = obj.get("/F", "unknown")
                        embedded_files.append(str(name))
                    # Recurse
                    for k, v in obj.items():
                        traverse(v, f"{path}/{k}")
                elif isinstance(obj, list):
                    for idx, item in enumerate(obj):
                        traverse(item, f"{path}[{idx}]")

            # Traverse from catalog and all objects in trailer
            traverse(catalog, "/Root")
            # Also traverse trailer itself (may contain /Encrypt, etc.)
            traverse(reader.trailer, "/Trailer")

            # ----- Generate findings -----
            def add_finding(category: str, severity: Severity, confidence: Confidence,
                            description: str, details: Optional[Dict] = None,
                            location: str = "") -> None:
                findings.append(Finding(
                    id=f"ASTRA-PDF-{len(findings)+1:04d}",
                    category=category,
                    severity=severity,
                    confidence=confidence,
                    description=description,
                    details=details or {},
                    location=location or "object",
                    evidence_kind="observed",
                ))

            if has_open_action:
                add_finding(
                    "open_action", Severity.HIGH, Confidence.HIGH,
                    "OpenAction found – document may execute an action on open.",
                    location="/Root/OpenAction"
                )
                capabilities.append(Capability(
                    name="Document Open Action",
                    confidence=Confidence.HIGH,
                    evidence=["/OpenAction present"],
                    description="The PDF contains an action that is executed automatically when the document is opened.",
                ))

            if has_js:
                add_finding(
                    "javascript", Severity.HIGH, Confidence.HIGH,
                    "JavaScript action detected – script may be executed by the viewer.",
                    location="object"
                )
                capabilities.append(Capability(
                    name="JavaScript Execution",
                    confidence=Confidence.HIGH,
                    evidence=["/JavaScript or /JS present"],
                    description="The PDF contains JavaScript that may be executed by the viewer.",
                ))

            if has_launch:
                add_finding(
                    "launch_action", Severity.HIGH, Confidence.HIGH,
                    "Launch action detected – document can execute an external program.",
                    location="object"
                )
                capabilities.append(Capability(
                    name="External Program Launch",
                    confidence=Confidence.HIGH,
                    evidence=["/Launch present"],
                    description="The PDF can launch an external executable or command.",
                ))

            for uri in uri_actions[:5]:
                add_finding(
                    "uri_link", Severity.MEDIUM, Confidence.HIGH,
                    f"URI link to external resource: {uri}",
                    details={"uri": uri},
                    location="object"
                )

            if embedded_files:
                for name in embedded_files[:3]:
                    add_finding(
                        "embedded_file", Severity.MEDIUM, Confidence.HIGH,
                        f"Embedded file detected: {name}",
                        details={"name": name},
                        location="object"
                    )
                capabilities.append(Capability(
                    name="Embedded Content",
                    confidence=Confidence.MEDIUM,
                    evidence=[f"Embedded file: {name}" for name in embedded_files[:3]],
                    description="The PDF contains embedded files that may be extracted and analyzed.",
                ))

            if reader.is_encrypted:
                add_finding(
                    "encrypted", Severity.INFO, Confidence.HIGH,
                    "Document is encrypted – content may be protected.",
                    location="/Encrypt"
                )

            # ----- Coverage and errors -----
            if not findings:
                # No suspicious findings, but we still have basic structure.
                # We can add an INFO finding for completeness.
                add_finding(
                    "pdf_basic", Severity.INFO, Confidence.HIGH,
                    "PDF parsed; no suspicious actions detected by ASTRA's current checks.",
                    details={"page_count": len(reader.pages)},
                    location="document"
                )

            return {
                "findings": findings,
                "capabilities": capabilities,
                "metadata": metadata,
                "structure": structure,
                "errors": errors,
                "heuristic": False,
            }

        except Exception as e:
            # Covers both "PdfReader() couldn't construct at all" (garbage
            # xref, truncated file) and "constructed fine but a lazy object
            # access blew up later" (malformed object graph, unsupported
            # filter, etc.) -- either way we still have the raw bytes, so
            # fall back to the coarser token scan instead of surfacing
            # nothing.
            parse_error = str(e)
            errors.append(
                f"PDF structural parser failed: {parse_error}"
            )

            fallback_findings, fallback_caps = self._raw_token_scan(data)

            # Parser failure is itself observable structural evidence.
            # It may indicate truncation, corruption, non-standard PDF
            # construction, or deliberate anti-parser behavior. It does
            # NOT by itself establish maliciousness.
            structural_finding = Finding(
                id="ASTRA-PDF-STRUCT-0001",
                category="pdf_structure_anomaly",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                description=(
                    "Standard PDF structural parsing failed: "
                    f"{parse_error}. The document may be malformed, "
                    "truncated, non-standard, or intentionally crafted. "
                    "Parser failure alone does not establish maliciousness."
                ),
                details={
                    "parser": "pypdf",
                    "error": parse_error,
                    "fallback": "raw_byte_token_scan",
                },
                location="document_structure",
                evidence_kind="observed",
            )

            fallback_findings.insert(0, structural_finding)

            structure = {
                "structured_parse": False,
                "parser": "pypdf",
                "parser_error": parse_error,
                "fallback_analysis": "raw_byte_token_scan",
                "fallback_confidence": "low",
            }

            metadata = {
                "structured_metadata_available": False,
                "reason": "PDF structural parsing failed",
            }

            return {
                "findings": fallback_findings,
                "capabilities": fallback_caps,
                "metadata": metadata,
                "structure": structure,
                "errors": errors,
                "heuristic": True,
            }

    def _raw_token_scan(self, data: bytes) -> tuple[List[Finding], List[Capability]]:
        """Regex-scan raw file bytes for dangerous PDF tokens.

        Used only when pypdf cannot parse the object tree at all (or blows
        up partway through). Confidence is deliberately lower than the
        structured path: a token like ``/JavaScript`` can appear in a
        comment, a string literal, or dead object with no functional
        effect, and this scan has no way to tell. It exists so a
        broken/anti-parser PDF doesn't silently look clean.
        """
        findings: List[Finding] = []
        capabilities: List[Capability] = []

        hits: Dict[str, str] = {}
        for category, pattern, label in RAW_TOKEN_PATTERNS:
            if re.search(pattern, data):
                hits[category] = label

        for category, label in hits.items():
            findings.append(Finding(
                id=f"ASTRA-PDF-HEUR-{len(findings) + 1:04d}",
                category=f"heuristic_{category}",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                description=(
                    f"{label} found via raw byte scan; the PDF's object "
                    "structure could not be parsed, so this token's actual "
                    "context and reachability could not be confirmed."
                ),
                location="raw_bytes",
                evidence_kind="heuristic",
            ))

        for match in list(RAW_URI_RE.finditer(data))[:5]:
            uri = match.group(1).decode("latin-1", "replace")
            findings.append(Finding(
                id=f"ASTRA-PDF-HEUR-{len(findings) + 1:04d}",
                category="heuristic_uri",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                description=f"URI token found via raw byte scan: {uri}",
                details={"uri": uri},
                location="raw_bytes",
                evidence_kind="heuristic",
            ))

        if {"open_action", "javascript", "launch_action"} & hits.keys():
            capabilities.append(Capability(
                name="Possible Automatic Action (unconfirmed structure)",
                confidence=Confidence.LOW,
                evidence=[f"raw token: {label}" for label in hits.values()],
                description=(
                    "Raw byte scan found tokens associated with automatic "
                    "document actions, but the PDF's object structure "
                    "could not be parsed to confirm whether they are wired "
                    "up and reachable."
                ),
                evidence_kind="heuristic",
            ))

        if not findings:
            findings.append(Finding(
                id="ASTRA-PDF-HEUR-0001",
                category="pdf_heuristic_clean",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                description=(
                    "PDF object structure could not be parsed and the raw "
                    "byte fallback scan found none of ASTRA's known "
                    "dangerous tokens. This does not rule out obfuscated "
                    "content the fallback scan doesn't cover."
                ),
                location="document",
                evidence_kind="heuristic",
            ))

        return findings, capabilities