"""Static script analysis without execution."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from astra.models.evidence import Capability, Confidence, Finding, Severity


class ScriptAnalyzer:
    """Analyze textual scripts without executing them."""

    NETWORK_PATTERNS = (
        "curl ",
        "wget ",
        "invoke-webrequest",
        "invoke-restmethod",
        "requests.get",
        "requests.post",
        "urllib",
        "http://",
        "https://",
    )

    PROCESS_PATTERNS = (
        "subprocess",
        "os.system",
        "popen",
        "start-process",
        "cmd.exe",
        "powershell",
        "bash -c",
        "sh -c",
    )

    FILE_PATTERNS = (
        "rm ",
        "mv ",
        "cp ",
        "chmod ",
        "chown ",
        "unlink(",
        "remove(",
        "write_text(",
        "write_bytes(",
    )

    PRIVILEGE_PATTERNS = (
        "sudo ",
        "setuid",
        "runas",
    )

    def analyze(self, path: str) -> Dict[str, Any]:
        p = Path(path)

        try:
            raw = p.read_bytes()
            text = raw.decode("utf-8", errors="replace")
        except OSError as exc:
            return {"error": f"Script analysis failed: {exc}"}

        lines = text.splitlines()
        first_line = lines[0] if lines else ""

        interpreter = None
        if first_line.startswith("#!"):
            interpreter = first_line[2:].strip()

        functions = self._functions(text)
        imports = self._imports(lines)

        structure = {
            "line_count": len(lines),
            "non_empty_lines": sum(bool(x.strip()) for x in lines),
            "comment_lines": sum(x.lstrip().startswith("#") for x in lines),
            "functions": functions[:100],
            "imports_or_sources": imports[:100],
            "shebang": first_line if first_line.startswith("#!") else None,
        }

        metadata = {
            "interpreter": interpreter,
            "encoding": "utf-8-or-compatible",
            "size_bytes": len(raw),
            "language_hint": self._language_hint(p.suffix.lower(), first_line),
        }

        capabilities: List[Capability] = []
        findings: List[Finding] = []

        lowered = text.lower()

        self._capability(
            lowered,
            self.NETWORK_PATTERNS,
            "Network Communication",
            "Script contains static indicators consistent with network communication.",
            capabilities,
        )

        self._capability(
            lowered,
            self.PROCESS_PATTERNS,
            "Process Execution",
            "Script contains static indicators consistent with spawning or invoking processes.",
            capabilities,
        )

        self._capability(
            lowered,
            self.FILE_PATTERNS,
            "Filesystem Modification",
            "Script contains static indicators consistent with modifying filesystem content.",
            capabilities,
        )

        self._capability(
            lowered,
            self.PRIVILEGE_PATTERNS,
            "Privilege Operations",
            "Script contains static indicators associated with elevated privileges.",
            capabilities,
        )

        suspicious = {
            "base64": ("Encoded Content", Severity.LOW),
            "eval(": ("Dynamic Evaluation", Severity.MEDIUM),
            "exec(": ("Dynamic Execution", Severity.MEDIUM),
            "frombase64string": ("Encoded PowerShell Content", Severity.MEDIUM),
        }

        for token, (label, severity) in suspicious.items():
            if token in lowered:
                findings.append(
                    Finding(
                        id=f"ASTRA-SCRIPT-{len(findings)+1:04d}",
                        category="script_pattern",
                        severity=severity,
                        confidence=Confidence.MEDIUM,
                        description=f"{label} indicator observed in script source.",
                        details={"indicator": token},
                        location="script",
                        evidence_kind="observed",
                    )
                )

        return {
            "structure": structure,
            "metadata": metadata,
            "capabilities": capabilities,
            "findings": findings,
        }

    @staticmethod
    def _functions(text: str) -> List[str]:
        patterns = [
            r"(?m)^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
            r"(?m)^\s*function\s+([A-Za-z_][A-Za-z0-9_-]*)",
            r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{",
        ]

        found = []
        for pattern in patterns:
            found.extend(re.findall(pattern, text))

        return sorted(set(found))

    @staticmethod
    def _imports(lines: List[str]) -> List[str]:
        result = []

        for line in lines:
            stripped = line.strip()

            if stripped.startswith(
                ("import ", "from ", "source ", ". ", "require ", "include ")
            ):
                result.append(stripped[:300])

        return result

    @staticmethod
    def _language_hint(ext: str, shebang: str) -> str:
        mapping = {
            ".py": "python",
            ".sh": "shell",
            ".ps1": "powershell",
            ".bat": "batch",
            ".cmd": "batch",
            ".js": "javascript",
            ".vbs": "vbscript",
        }

        if ext in mapping:
            return mapping[ext]

        lower = shebang.lower()

        for name in ("python", "bash", "sh", "node", "perl", "ruby"):
            if name in lower:
                return name

        return "unknown-script"

    @staticmethod
    def _capability(
        text: str,
        patterns,
        name: str,
        description: str,
        capabilities: List[Capability],
    ) -> None:
        hits = sorted({p.strip() for p in patterns if p in text})

        if hits:
            capabilities.append(
                Capability(
                    name=name,
                    confidence=Confidence.MEDIUM,
                    evidence=hits,
                    description=description,
                    evidence_kind="inferred",
                )
            )
