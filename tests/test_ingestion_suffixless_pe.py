"""Regression test: logical upload names must never replace the physical file path."""

from astra.core.ingestion import ingest_artifact
from astra.models.evidence import ArtifactType


def _minimal_pe(machine: int = 0x8664) -> bytes:
    """Build only the bytes ingestion.identify() needs to validate a PE header."""
    data = bytearray(512)
    data[0:2] = b"MZ"
    pe_offset = 0x80
    data[0x3C:0x40] = pe_offset.to_bytes(4, "little")
    data[pe_offset:pe_offset + 4] = b"PE\x00\x00"
    data[pe_offset + 4:pe_offset + 6] = machine.to_bytes(2, "little")
    return bytes(data)


def test_suffixless_physical_path_with_exe_display_name_detects_pe64(tmp_path):
    physical = tmp_path / "quarantined-object-with-no-suffix"
    physical.write_bytes(_minimal_pe())

    artifact = ingest_artifact(
        physical,
        display_name="sample.exe",
    )

    assert artifact.name == "sample.exe"
    assert artifact.extension == ".exe"
    assert artifact.detected_type == ArtifactType.PE64
    assert artifact.type_mismatch is False
