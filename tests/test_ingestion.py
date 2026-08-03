from pathlib import Path
import zipfile

from astra.core.ingestion import ingest_artifact
from astra.models.evidence import ArtifactType


def test_pdf_detection(tmp_path: Path):
    sample = tmp_path / "sample.pdf"
    sample.write_bytes(b"%PDF-1.7\nminimal")
    artifact = ingest_artifact(sample)
    assert artifact.detected_type == ArtifactType.PDF


def test_ooxml_before_generic_zip(tmp_path: Path):
    sample = tmp_path / "sample.docx"
    with zipfile.ZipFile(sample, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document/>")
    artifact = ingest_artifact(sample)
    assert artifact.detected_type == ArtifactType.OFFICE
