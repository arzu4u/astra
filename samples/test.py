#!/usr/bin/env python3
"""
generate_test_file.py - Create a harmless but suspicious-looking file for ASTRA testing.

If gcc (MinGW) is installed, it compiles a C file into test.exe with:
  - Anti-debug API (IsDebuggerPresent)
  - Process injection primitives (OpenProcess, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread)
  - Network APIs (InternetOpenA, InternetConnectA, HttpSendRequestA)
  - High-entropy section (by embedding a large random data array)
  - Suspicious strings (URLs, domains, registry keys)

If no compiler is found, it creates a test.txt file with the same suspicious strings
and a base64-encoded PowerShell command to test string/IOC extraction.
"""

import os
import subprocess
import sys
import random
import base64

# ====== C source code ======
C_CODE = r'''
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#pragma comment(lib, "wininet.lib")

// Large random data to increase section entropy (packing-like)
unsigned char random_data[4096] = {
    // Fill with random-looking bytes at compile time
};

int main() {
    // Anti-debug
    if (IsDebuggerPresent()) {
        printf("Debugger detected\n");
    }

    // Process injection primitives (no actual injection)
    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    if (hProcess) {
        LPVOID pMem = VirtualAllocEx(hProcess, NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
        if (pMem) {
            WriteProcessMemory(hProcess, pMem, "test", 4, NULL);
            CreateRemoteThread(hProcess, NULL, 0,
                (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandle("kernel32.dll"), "ExitProcess"),
                NULL, 0, NULL);
            VirtualFreeEx(hProcess, pMem, 0, MEM_RELEASE);
        }
        CloseHandle(hProcess);
    }

    // Network imports (no actual connection)
    HINTERNET hInternet = InternetOpenA("TestAgent", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (hInternet) {
        HINTERNET hConnect = InternetConnectA(hInternet, "example.com", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        if (hConnect) {
            HttpSendRequestA(hConnect, NULL, 0, NULL, 0);
            InternetCloseHandle(hConnect);
        }
        InternetCloseHandle(hInternet);
    }

    // Suspicious strings embedded in the binary
    // (will be visible in ASTRA's string extraction)
    const char *urls[] = {
        "https://malicious-domain.xyz/update",
        "http://evil.com/c2",
        "ftp://files.example.org",
    };
    const char *domains[] = {
        "malicious-domain.xyz",
        "evil.com",
        "files.example.org",
    };
    const char *ips[] = {
        "192.168.1.100",
        "8.8.8.8",
    };
    const char *paths[] = {
        "C:\\Windows\\System32\\svchost.exe",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    };

    // Use them to prevent optimization
    for (int i = 0; i < 3; i++) {
        printf("%s\n", urls[i]);
    }
    return 0;
}
'''

def generate_random_c_array(size=4096):
    """Return a C array initializer with random bytes."""
    data = [random.randint(0, 255) for _ in range(size)]
    lines = []
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{x:02x}" for x in data[i:i+16])
        lines.append(f"    {chunk},")
    return "\n".join(lines[:-1])  # remove trailing comma

def compile_with_gcc(source_path, output_path):
    """Try to compile using gcc (MinGW)."""
    try:
        subprocess.run(
            ["gcc", "-o", output_path, source_path, "-lwininet", "-lws2_32"],
            check=True,
            capture_output=True,
            text=True
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False

def main():
    print("[*] Generating test file for ASTRA...")

    # Try to compile a PE
    c_file = "suspicious.c"
    exe_file = "test.exe"

    # Insert random data into the C source
    random_data = generate_random_c_array()
    final_c = C_CODE.replace("    // Fill with random-looking bytes at compile time", random_data)

    with open(c_file, "w") as f:
        f.write(final_c)

    if compile_with_gcc(c_file, exe_file):
        print(f"[+] Compiled '{exe_file}' successfully!")
        print("[+] You can now analyze it with ASTRA:")
        print(f"    astra {exe_file}")
        print("    # or upload to the Streamlit dashboard")
        # Clean up .c file
        os.remove(c_file)
        return

    # Fallback: if no compiler, create a text file with suspicious strings
    print("[!] gcc not found. Cannot create PE. Creating a text file instead.")
    txt_file = "suspicious.txt"
    with open(txt_file, "w") as f:
        f.write("""Suspicious strings for ASTRA testing:
https://malicious-domain.xyz/update
http://evil.com/c2
ftp://files.example.org
malicious-domain.xyz
evil.com
files.example.org
192.168.1.100
8.8.8.8
user@malicious.com
C:\\Windows\\System32\\svchost.exe
HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run

# Base64-encoded PowerShell command (decodes to "Write-Host 'Hello'")
cG93ZXJzaGVsbCAtY29tbWFuZCAiV3JpdGUtSG9zdCAnSGVsbG8nIg==

# Encoded command pattern
powershell -enc cG93ZXJzaGVsbCAtY29tbWFuZCAiV3JpdGUtSG9zdCAnSGVsbG8nIg==
""")
    print(f"[+] Created '{txt_file}' with suspicious strings.")
    print("[+] You can analyze this with ASTRA to test IOC and string extraction:")
    print(f"    astra {txt_file}")
    print("    # or upload to the Streamlit dashboard")

if __name__ == "__main__":
    main()
