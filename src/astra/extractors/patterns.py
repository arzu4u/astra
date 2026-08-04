"""Deterministic pattern matching over extracted strings.

This complements IOC extraction: IOCs surface *what* was referenced
(a URL, a domain, an IP). This module flags *how* it's invoked when the
string content resembles known living-off-the-land / downloader /
obfuscation command-line patterns. Matching a pattern here is still
just a static, textual observation — it is not proof the file runs,
or was ever meant to run, that command.
"""

from __future__ import annotations

import re
from typing import Dict, List, NamedTuple

from astra.models.evidence import Confidence, Finding, Severity


class CommandPattern(NamedTuple):
    category: str
    severity: Severity
    confidence: Confidence
    description: str
    regex: "re.Pattern[str]"


COMMAND_PATTERNS: List[CommandPattern] = [
    CommandPattern(
        "powershell_encoded_command",
        Severity.HIGH,
        Confidence.MEDIUM,
        "PowerShell invocation with an encoded/obfuscated command argument.",
        re.compile(r"powershell(?:\.exe)?\s+[^\n]*?(-enc(?:odedcommand)?)\b", re.I),
    ),
    CommandPattern(
        "powershell_download_cradle",
        Severity.HIGH,
        Confidence.MEDIUM,
        "PowerShell string consistent with a download-and-execute cradle "
        "(IEX / DownloadString / Invoke-WebRequest).",
        re.compile(
            r"(iex\s*\(|invoke-expression|downloadstring|downloadfile|"
            r"invoke-webrequest|start-bitstransfer)",
            re.I,
        ),
    ),
    CommandPattern(
        "lolbin_reference",
        Severity.MEDIUM,
        Confidence.LOW,
        "Reference to a Windows binary commonly abused to proxy execution "
        "or fetch payloads (LOLBin).",
        re.compile(
            r"\b(mshta|certutil|regsvr32|rundll32|bitsadmin|wscript|cscript|"
            r"msbuild|installutil|wmic)(?:\.exe)?\b",
            re.I,
        ),
    ),
    CommandPattern(
        "base64_shell_pipe",
        Severity.MEDIUM,
        Confidence.LOW,
        "String consistent with piping a base64-decoded payload into a shell.",
        re.compile(r"base64\s+-d[^|\n]*\|\s*(bash|sh)\b", re.I),
    ),
    CommandPattern(
        "macro_autoexec",
        Severity.MEDIUM,
        Confidence.LOW,
        "Office macro auto-run entry point referenced in extracted strings.",
        re.compile(r"\b(auto_?open|auto_?exec|document_open|workbook_open)\b", re.I),
    ),
]


def scan_command_patterns(strings: Dict[str, List[str]], limit_per_pattern: int = 5) -> List[Finding]:
    """Run COMMAND_PATTERNS over extracted ascii/utf16le strings.

    Returns one Finding per (pattern, matching string) up to
    ``limit_per_pattern`` matches per pattern, to keep output bounded on
    large files with many hits of the same kind.
    """
    findings: List[Finding] = []
    all_strings = strings.get("ascii", []) + strings.get("utf16le", [])

    for pattern in COMMAND_PATTERNS:
        matched = 0
        for text in all_strings:
            if matched >= limit_per_pattern:
                break
            if pattern.regex.search(text):
                findings.append(
                    Finding(
                        id=f"ASTRA-CMD-{pattern.category}-{matched + 1:03d}",
                        category=pattern.category,
                        severity=pattern.severity,
                        confidence=pattern.confidence,
                        description=pattern.description,
                        details={"matched_string": text[:200]},
                        location="strings",
                        evidence_kind="heuristic",
                    )
                )
                matched += 1
    return findings
