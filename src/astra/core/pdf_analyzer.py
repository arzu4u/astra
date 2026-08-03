"""PDF structure and security analysis using pypdf (no execution)."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any, Dict, List, Optional

import pypdf

from astra.models.evidence import Confidence, Finding, Severity


class PDFAnalyzer:
    """Static PDF analyzer. Extracts metadata, structure, and suspicious actions."""

    def analyze(self, filepath: str) -> Dict[str, Any]:
        """
        Return a dict with:
          - findings: List[Finding]
          - capabilities: List[dict] (name, confidence, evidence, description)
          - metadata: dict
          - structure: dict (page_count, is_encrypted)
          - errors: list
        """
        findings: List[Finding] = []
        capabilities: List[Dict[str, Any]] = []
        metadata: Dict[str, Any] = {}
        structure: Dict[str, Any] = {}
        errors: List[str] = []

        try:
            with open(filepath, "rb") as f:
                reader = pypdf.PdfReader(f)
        except Exception as e:
            errors.append(f"Failed to parse PDF: {e}")
            return {
                "findings": findings,
                "capabilities": capabilities,
                "metadata": metadata,
                "structure": structure,
                "errors": errors,
            }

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

        # Helper to traverse nested dictionaries/lists
        def traverse(obj, path=""):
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
            capabilities.append({
                "name": "Document Open Action",
                "confidence": Confidence.HIGH,
                "evidence": ["/OpenAction present"],
                "description": "The PDF contains an action that is executed automatically when the document is opened.",
            })

        if has_js:
            add_finding(
                "javascript", Severity.HIGH, Confidence.HIGH,
                "JavaScript action detected – script may be executed by the viewer.",
                location="object"
            )
            capabilities.append({
                "name": "JavaScript Execution",
                "confidence": Confidence.HIGH,
                "evidence": ["/JavaScript or /JS present"],
                "description": "The PDF contains JavaScript that may be executed by the viewer.",
            })

        if has_launch:
            add_finding(
                "launch_action", Severity.HIGH, Confidence.HIGH,
                "Launch action detected – document can execute an external program.",
                location="object"
            )
            capabilities.append({
                "name": "External Program Launch",
                "confidence": Confidence.HIGH,
                "evidence": ["/Launch present"],
                "description": "The PDF can launch an external executable or command.",
            })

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
            capabilities.append({
                "name": "Embedded Content",
                "confidence": Confidence.MEDIUM,
                "evidence": [f"Embedded file: {name}" for name in embedded_files[:3]],
                "description": "The PDF contains embedded files that may be extracted and analyzed.",
            })

        if reader.is_encrypted:
            add_finding(
                "encrypted", Severity.INFO, Confidence.HIGH,
                "Document is encrypted – content may be protected.",
                location="/Encrypt"
            )

        # ----- Check for object streams (indicates complexity) -----
        # pypdf doesn't directly expose object streams count, but we can try to detect
        # by checking for /ObjStm in trailer or objects.
        # Simple: if trailer has /XRefStm or we find compressed objects.
        has_obj_stm = False
        if "/XRefStm" in reader.trailer:
            has_obj_stm = True
        # Also check if any object is compressed (pypdf can't easily tell, but we can look for /Filter /FlateDecode)
        # We'll skip for v0.1; this is a low‑severity finding.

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
        }