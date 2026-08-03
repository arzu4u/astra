"""Deterministic capability inference from PE imports."""

from __future__ import annotations

from typing import Dict, Iterable, List, Set

from astra.models.evidence import Capability, Confidence

CAPABILITY_RULES: List[Dict[str, object]] = [
    {"name": "Process Injection", "apis": {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}, "min": 3, "confidence": Confidence.HIGH},
    {"name": "Process Injection (Nt API)", "apis": {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "NtCreateThreadEx"}, "min": 3, "confidence": Confidence.HIGH},
    {"name": "Network Communication", "apis": {"InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW"}, "min": 2, "confidence": Confidence.MEDIUM},
    {"name": "Socket Communication", "apis": {"WSAStartup", "socket", "connect", "send", "recv"}, "min": 3, "confidence": Confidence.MEDIUM},
    {"name": "Anti-Debugging", "apis": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}, "min": 1, "confidence": Confidence.MEDIUM},
    {"name": "Service Manipulation", "apis": {"OpenSCManagerA", "OpenSCManagerW", "CreateServiceA", "CreateServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW"}, "min": 2, "confidence": Confidence.MEDIUM},
]


def infer_capabilities(imported_apis: Iterable[str]) -> List[Capability]:
    api_set: Set[str] = set(imported_apis)
    capabilities: List[Capability] = []
    for rule in CAPABILITY_RULES:
        required = set(rule["apis"])
        present = sorted(required & api_set)
        if len(present) >= int(rule["min"]):
            name = str(rule["name"])
            capabilities.append(Capability(
                name=name,
                confidence=rule["confidence"],
                evidence=[f"import:{api}" for api in present],
                description=f"Static imports are consistent with {name.lower()} capability; runtime use is not established.",
            ))
    return capabilities
