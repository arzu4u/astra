"""Deep PE structure and anomaly analysis."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set

import pefile

from astra.models.evidence import Confidence, Finding, Severity
from astra.reasoning.capabilities import infer_capabilities
from astra.utils.entropy import calculate_entropy


class PEAnalyzer:
    """Static PE analyzer. It never executes the target file."""

    PACKER_SECTION_PREFIXES = ("upx", ".aspack", ".vmp", ".themida", "mpress")

    def analyze(self, filepath: str) -> Dict[str, Any]:
        started = time.perf_counter()
        try:
            pe = pefile.PE(filepath, fast_load=False)
            pe.parse_data_directories()
        except Exception as exc:
            return {"error": f"Failed to parse PE: {exc}"}

        imports = self._extract_imports(pe)
        all_apis = {api for values in imports.values() for api in values if not api.startswith("ordinal:")}
        structure = self._structure(pe, imports)
        metadata = self._metadata(pe)
        findings = self._findings(pe, structure, metadata, all_apis)
        capabilities = infer_capabilities(all_apis)

        return {
            "structure": structure,
            "metadata": metadata,
            "findings": findings,
            "capabilities": capabilities,
            "analysis_duration_ms": int((time.perf_counter() - started) * 1000),
        }

    def _extract_imports(self, pe: pefile.PE) -> Dict[str, List[str]]:
        result: Dict[str, List[str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("utf-8", "replace") if entry.dll else "unknown"
            values = []
            for imp in entry.imports:
                if imp.name:
                    values.append(imp.name.decode("utf-8", "replace"))
                else:
                    values.append(f"ordinal:{imp.ordinal}")
            result[dll] = values
        return result

    def _structure(self, pe: pefile.PE, imports: Dict[str, List[str]]) -> Dict[str, Any]:
        machine_map = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64"}
        subsystem_map = {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 10: "EFI_APPLICATION", 16: "WINDOWS_BOOT_APPLICATION"}
        sections = []
        for section in pe.sections:
            data = section.get_data()
            sections.append({
                "name": section.Name.decode("utf-8", "replace").rstrip("\x00"),
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": int(section.Misc_VirtualSize),
                "raw_size": int(section.SizeOfRawData),
                "entropy": round(calculate_entropy(data), 4),
                "readable": bool(section.Characteristics & 0x40000000),
                "writable": bool(section.Characteristics & 0x80000000),
                "executable": bool(section.Characteristics & 0x20000000),
                "characteristics": hex(section.Characteristics),
            })

        return {
            "architecture": machine_map.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
            "subsystem": subsystem_map.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "sections": sections,
            "imports": imports,
            "exports": self._exports(pe),
        }

    def _exports(self, pe: pefile.PE) -> List[str]:
        exports = []
        directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if directory:
            for symbol in directory.symbols:
                exports.append(symbol.name.decode("utf-8", "replace") if symbol.name else f"ordinal:{symbol.ordinal}")
        return exports

    def _metadata(self, pe: pefile.PE) -> Dict[str, Any]:
        timestamp = int(pe.FILE_HEADER.TimeDateStamp)
        # Presence of IMAGE_DIRECTORY_ENTRY_SECURITY means a certificate table exists.
        # It does NOT prove that Authenticode is cryptographically valid or trusted.
        security_index = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_SECURITY")
        data_directories = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
        security_dir = (
            data_directories[security_index]
            if security_index is not None and security_index < len(data_directories)
            else None
        )
        certificate_table_present = bool(
            security_dir is not None and security_dir.VirtualAddress and security_dir.Size
        )
        overlay_offset = pe.get_overlay_data_start_offset()
        overlay_size = len(pe.__data__) - overlay_offset if overlay_offset is not None else 0
        return {
            "compilation_timestamp_raw": timestamp,
            "compilation_timestamp_utc": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat() if timestamp else None,
            "checksum_header": int(pe.OPTIONAL_HEADER.CheckSum),
            "checksum_generated": int(pe.generate_checksum()),
            "checksum_matches": bool(pe.OPTIONAL_HEADER.CheckSum and pe.verify_checksum()),
            "certificate_table_present": certificate_table_present,
            "authenticode_validated": False,
            "overlay_offset": overlay_offset,
            "overlay_size": overlay_size,
        }

    def _findings(self, pe: pefile.PE, structure: Dict[str, Any], metadata: Dict[str, Any], apis: Set[str]) -> List[Finding]:
        findings: List[Finding] = []

        def add(category: str, severity: Severity, confidence: Confidence, description: str, details: Dict[str, Any] | None = None, location: str | None = None) -> None:
            findings.append(Finding(
                id=f"ASTRA-{len(findings)+1:04d}", category=category, severity=severity,
                confidence=confidence, description=description, details=details or {}, location=location,
            ))

        for section in structure["sections"]:
            name = section["name"]
            if section["entropy"] > 7.5 and section["raw_size"] > 1024:
                add("high_entropy_section", Severity.MEDIUM, Confidence.MEDIUM,
                    f"Section {name!r} has high entropy ({section['entropy']:.2f}); packing or compressed/encrypted content is possible.",
                    {"entropy": section["entropy"], "size": section["raw_size"]}, f"section:{name}")
            if section["readable"] and section["writable"] and section["executable"]:
                add("rwx_section", Severity.MEDIUM, Confidence.HIGH,
                    f"Section {name!r} is readable, writable and executable.", location=f"section:{name}")
            if name.lower().startswith(self.PACKER_SECTION_PREFIXES):
                add("packer_section_name", Severity.MEDIUM, Confidence.MEDIUM,
                    f"Section name {name!r} resembles a known packer/protector convention.", location=f"section:{name}")

        anti_debug = sorted(apis & {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW"})
        if anti_debug:
            add("anti_analysis_imports", Severity.MEDIUM, Confidence.MEDIUM,
                "Imports include APIs that can support anti-debugging or environment checks.", {"apis": anti_debug})

        now = int(time.time())
        timestamp = metadata["compilation_timestamp_raw"]
        if timestamp == 0:
            add("timestamp_anomaly", Severity.LOW, Confidence.HIGH, "PE compilation timestamp is zero.")
        elif timestamp > now + 86400:
            add("timestamp_anomaly", Severity.LOW, Confidence.MEDIUM, "PE compilation timestamp is more than one day in the future.", {"timestamp": timestamp})
        elif timestamp < 946684800:
            add("timestamp_anomaly", Severity.LOW, Confidence.LOW, "PE compilation timestamp predates 2000; timestamp may be unusual or manipulated.", {"timestamp": timestamp})

        if metadata["overlay_size"] > 0:
            add("overlay_data", Severity.INFO, Confidence.HIGH,
                f"PE contains {metadata['overlay_size']} bytes of overlay data.",
                {"offset": metadata["overlay_offset"], "size": metadata["overlay_size"]})

        if metadata["certificate_table_present"]:
            add("certificate_table", Severity.INFO, Confidence.HIGH,
                "A PE certificate table is present; ASTRA v0.1 does not validate Authenticode trust.")
        else:
            add("no_certificate_table", Severity.INFO, Confidence.HIGH,
                "No PE certificate table was observed. This alone is not evidence of malware.")

        if metadata["checksum_header"] and not metadata["checksum_matches"]:
            add("checksum_mismatch", Severity.LOW, Confidence.HIGH,
                "PE header checksum does not match the generated checksum.")

        return findings
