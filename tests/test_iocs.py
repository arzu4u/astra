from astra.extractors.iocs import extract_iocs


def test_ioc_extraction():
    strings = {"ascii": ["visit https://example.org/a", "server 8.8.8.8", "x@test.example"], "utf16le": []}
    result = extract_iocs(strings)
    assert "https://example.org/a" in result["urls"]
    assert "example.org" in result["domains"]
    assert "8.8.8.8" in result["ips"]
