from astra.extractors.iocs import extract_iocs, iocs_to_findings
from astra.extractors.patterns import scan_command_patterns


def test_iocs_are_promoted_to_findings():
    """Regression test: extract_iocs() used to feed the IOCs tab only.
    A file whose only signal was a suspicious URL/domain produced zero
    findings and the UI assessment read 'NO FINDINGS'.
    """
    strings = {"ascii": ["beacon to https://malicious-domain.invalid/update"], "utf16le": []}
    iocs = extract_iocs(strings)
    findings = iocs_to_findings(iocs)

    assert findings, "IOC hits must produce at least one finding"
    assert any("malicious-domain.invalid" in f.description for f in findings)


def test_command_pattern_scan_flags_encoded_powershell():
    strings = {
        "ascii": ["/JavaScript /Launch powershell.exe -EncodedCommand"],
        "utf16le": [],
    }
    findings = scan_command_patterns(strings)
    assert any(f.category == "powershell_encoded_command" for f in findings)


def test_command_pattern_scan_empty_on_benign_strings():
    strings = {"ascii": ["hello world", "readme.txt"], "utf16le": []}
    findings = scan_command_patterns(strings)
    assert findings == []
