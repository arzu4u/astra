"""Stages 01-03: safe ingestion, identification and fingerprinting."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path
from typing import Tuple

from astra.models.evidence import Artifact, ArtifactType

MAX_FILE_SIZE = 50 * 1024 * 1024
SCRIPT_EXTENSIONS = {".ps1", ".vbs", ".js", ".jse", ".bat", ".cmd", ".sh", ".py"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}
OFFICE_EXTENSIONS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf"}


def _looks_like_ooxml(path: Path) -> bool:
    """Distinguish OOXML containers from ordinary ZIP files."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            return "[Content_Types].xml" in names and any(
                name.startswith(("word/", "xl/", "ppt/")) for name in names
            )
    except (zipfile.BadZipFile, OSError):
        return False


def identify(path: Path, head: bytes) -> Tuple[ArtifactType, str]:
    ext = path.suffix.lower()

    if head.startswith(b"MZ"):
        # Validate PE signature and machine field rather than trusting MZ alone.
        if len(head) >= 0x40:
            try:
                with path.open("rb") as handle:
                    handle.seek(0x3C)
                    pe_offset = int.from_bytes(handle.read(4), "little")
                    handle.seek(pe_offset)
                    if handle.read(4) == b"PE\x00\x00":
                        machine = int.from_bytes(handle.read(2), "little")
                        return (
                            ArtifactType.PE64 if machine in {0x8664, 0xAA64} else ArtifactType.PE32,
                            "application/vnd.microsoft.portable-executable",
                        )
            except OSError:
                pass

    if head.startswith(b"%PDF-"):
        return ArtifactType.PDF, "application/pdf"
    if head.startswith(b"\x7fELF"):
        return ArtifactType.ELF, "application/x-elf"
    if head[:4] in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"}:
        return ArtifactType.MACHO, "application/x-mach-binary"

    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        if _looks_like_ooxml(path):
            return ArtifactType.OFFICE, "application/vnd.openxmlformats-officedocument"
        return ArtifactType.ARCHIVE, "application/zip"

    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return ArtifactType.OFFICE, "application/x-ole-storage"

    if ext in SCRIPT_EXTENSIONS:
        return ArtifactType.SCRIPT, "text/plain"
    if ext in OFFICE_EXTENSIONS:
        return ArtifactType.OFFICE, "application/octet-stream"
    if ext in ARCHIVE_EXTENSIONS:
        return ArtifactType.ARCHIVE, "application/octet-stream"

    if b"\x00" not in head:
        return ArtifactType.TEXT, "text/plain"
    return ArtifactType.UNKNOWN, "application/octet-stream"


def ingest_artifact(file_path: Path) -> Artifact:
    path = file_path.expanduser().resolve()
    if not path.exists() or not path.is_file():
        raise ValueError(f"File not found or not a regular file: {path}")

    size = path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"File too large: {size:,} bytes (max {MAX_FILE_SIZE:,})")

    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    head = b""

    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                if not head:
                    head = chunk[:4096]
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
    except OSError as exc:
        raise ValueError(f"Failed to read file: {exc}") from exc

    detected_type, mime_type = identify(path, head)
    ext = path.suffix.lower()

    expected = None
    if ext in {".exe", ".dll", ".sys"}:
        expected = {ArtifactType.PE32, ArtifactType.PE64}
    elif ext == ".pdf":
        expected = {ArtifactType.PDF}
    elif ext in OFFICE_EXTENSIONS:
        expected = {ArtifactType.OFFICE}
    elif ext in SCRIPT_EXTENSIONS:
        expected = {ArtifactType.SCRIPT, ArtifactType.TEXT}
    elif ext in ARCHIVE_EXTENSIONS:
        expected = {ArtifactType.ARCHIVE}

    mismatch = bool(expected and detected_type not in expected)
    return Artifact(
        path=str(path), name=path.name, size_bytes=size,
        sha256=sha256.hexdigest(), sha1=sha1.hexdigest(), md5=md5.hexdigest(),
        detected_type=detected_type, mime_type=mime_type, extension=ext,
        type_mismatch=mismatch,
    )
