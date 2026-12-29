from pathlib import Path

import pypdf

from astra.core.pdf_analyzer import PDFAnalyzer


def _add_js(writer, code):
    """What add_js did: pypdf 7 removed it. The script stands behind an indirect /Names reference."""
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    action = writer._add_object(DictionaryObject({
        NameObject("/Type"): NameObject("/Action"), NameObject("/S"): NameObject("/JavaScript"), NameObject("/JS"): TextStringObject(code)}))
    tree = DictionaryObject({NameObject("/Names"): ArrayObject([TextStringObject("script"), action])})
    writer._root_object[NameObject("/Names")] = DictionaryObject({NameObject("/JavaScript"): tree})


def test_well_formed_pdf_with_js_does_not_crash(tmp_path: Path):
    """Regression test: PdfReader used to be constructed inside a
    `with open(...) as f:` block that closed the file handle immediately.
    pypdf reads objects lazily, so any real (well-formed) PDF whose
    metadata/pages/trailer triggered a lazy read after that point could
    raise ValueError('seek of closed file') mid-analysis. This must not
    happen regardless of how the JavaScript is wired into the object graph
    (inline or via an indirect reference under /Names).
    """
    sample = tmp_path / "js.pdf"
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    _add_js(writer, "app.alert('hi');")
    with sample.open("wb") as f:
        writer.write(f)

    result = PDFAnalyzer().analyze(str(sample))

    assert result["errors"] == []
    assert result["heuristic"] is False
    # JS reached via an indirect /Names/JavaScript reference must still be found.
    assert any(f.category == "javascript" for f in result["findings"])
    assert any(c.name == "JavaScript Execution" for c in result["capabilities"])


def test_capabilities_are_dataclass_instances(tmp_path: Path):
    """Regression test: capabilities used to be plain dicts, but callers
    (e.g. the Streamlit UI) access them as `cap.name` / `cap.confidence`.
    A dict there raises AttributeError the first time a PDF with a real
    OpenAction/JS/Launch action is analyzed successfully.
    """
    sample = tmp_path / "js.pdf"
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    _add_js(writer, "app.alert('hi');")
    with sample.open("wb") as f:
        writer.write(f)

    result = PDFAnalyzer().analyze(str(sample))
    for cap in result["capabilities"]:
        # Attribute access must work -- this raises on a dict.
        assert cap.name
        assert cap.confidence
        assert cap.evidence


def test_malformed_pdf_falls_back_to_heuristic_scan(tmp_path: Path):
    """A PDF with no valid xref/startxref can't be parsed by pypdf, but
    should still surface the dangerous tokens it can see in the raw bytes
    instead of returning nothing.
    """
    sample = tmp_path / "broken.pdf"
    sample.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Count 0 >> endobj\n"
        b"3 0 obj << /S /URI /URI (https://malicious-domain.invalid/update) >> endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )

    result = PDFAnalyzer().analyze(str(sample))

    assert result["heuristic"] is True
    assert result["errors"]
    categories = {f.category for f in result["findings"]}
    assert "heuristic_open_action" in categories
    assert any(f.category == "heuristic_uri" for f in result["findings"])
