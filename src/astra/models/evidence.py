"""Normalized evidence models used by ASTRA."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class ArtifactType(str, Enum):
    PE32 = "pe32"
    PE64 = "pe64"
    ELF = "elf"
    MACHO = "macho"
    PDF = "pdf"
    OFFICE = "office"
    SCRIPT = "script"
    ARCHIVE = "archive"
    IMAGE = "image"
    TEXT = "text"
    UNKNOWN = "unknown"


class AnalysisStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"
    NOT_APPLICABLE = "not_applicable"


@dataclass
class Finding:
    id: str
    category: str
    severity: Severity
    confidence: Confidence
    description: str
    details: Dict[str, Any] = field(default_factory=dict)
    location: Optional[str] = None
    evidence_kind: str = "observed"


@dataclass
class Capability:
    name: str
    confidence: Confidence
    evidence: List[str]
    description: str
    evidence_kind: str = "inferred"


@dataclass
class Artifact:
    path: str
    name: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    detected_type: ArtifactType
    mime_type: str
    extension: str
    type_mismatch: bool = False
    overall_entropy: float = 0.0


@dataclass
class AnalysisResult:
    artifact: Artifact
    status: AnalysisStatus
    coverage: Dict[str, AnalysisStatus]
    findings: List[Finding] = field(default_factory=list)
    capabilities: List[Capability] = field(default_factory=list)
    iocs: Dict[str, List[str]] = field(default_factory=dict)
    strings: Dict[str, List[str]] = field(default_factory=dict)
    structure: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    analysis_duration_ms: int = 0
    analysis_timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
