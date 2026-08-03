#!/usr/bin/env python3
"""Generate safe, inert fixtures for ASTRA static-analysis testing."""
from __future__ import annotations
import argparse, base64, hashlib, json, random, shutil, subprocess
from pathlib import Path

OUT = Path("astra_fixtures")
STRINGS = r'''https://malicious-domain.invalid/update
http://c2-example.invalid/beacon
malicious-domain.invalid
c2-example.invalid
192.0.2.123
198.51.100.44
analyst-test@example.invalid
C:\Windows\System32\svchost.exe
C:\Users\Public\update.exe
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
powershell.exe -EncodedCommand
cmd.exe /c
'''
PE = r'''
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
/* SAFE ASTRA FIXTURE: suspicious API addresses are retained but never called. */
volatile FARPROC astra_api_refs[] = {
 (FARPROC)IsDebuggerPresent, (FARPROC)OpenProcess, (FARPROC)VirtualAllocEx,
 (FARPROC)WriteProcessMemory, (FARPROC)CreateRemoteThread,
 (FARPROC)RegSetValueExA, (FARPROC)InternetOpenA,
 (FARPROC)InternetConnectA, (FARPROC)HttpOpenRequestA, (FARPROC)HttpSendRequestA
};
volatile const char *astra_strings[] = {
 "https://malicious-domain.invalid/update", "http://c2-example.invalid/beacon",
 "malicious-domain.invalid", "c2-example.invalid", "192.0.2.123",
 "198.51.100.44", "analyst-test@example.invalid",
 "C:\\Windows\\System32\\svchost.exe", "C:\\Users\\Public\\update.exe",
 "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
 "powershell.exe -EncodedCommand", "cmd.exe /c"
};
volatile unsigned char astra_entropy_blob[] = {
__BYTES__
};
int main(void) {
 volatile unsigned long marker=(unsigned long)(sizeof(astra_api_refs)+sizeof(astra_strings)+sizeof(astra_entropy_blob));
 printf("ASTRA inert fixture: %lu\n", marker);
 return 0;
}
'''
BENIGN = '#include <stdio.h>\nint main(void){puts("ASTRA benign fixture");return 0;}\n'

def digest(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024), b""): h.update(b)
    return h.hexdigest()

def byte_array(n=16384):
    r=random.Random(1337); data=[r.randrange(256) for _ in range(n)]
    return "\n".join("    "+", ".join(f"0x{x:02x}" for x in data[i:i+16])+"," for i in range(0,n,16))

def compiler():
    for n in ("x86_64-w64-mingw32-gcc","i686-w64-mingw32-gcc"):
        if shutil.which(n): return n

def compile_pe(cc,cfile,exe,libs=()):
    cmd=[cc,"-O0","-fno-lto","-o",str(exe),str(cfile)] + [f"-l{x}" for x in libs]
    p=subprocess.run(cmd,capture_output=True,text=True)
    return p.returncode==0,p.stderr.strip()

def main():
    ap=argparse.ArgumentParser(description="Generate safe inert ASTRA fixtures")
    ap.add_argument("--clean",action="store_true")
    a=ap.parse_args()
    if a.clean and OUT.exists(): shutil.rmtree(OUT)
    OUT.mkdir(exist_ok=True); rec=[]

    p=OUT/"suspicious_strings.txt"
    enc=base64.b64encode(b"Write-Host 'ASTRA harmless fixture'").decode()
    p.write_text("ASTRA SAFE STRING FIXTURE\n"+STRINGS+"\nBase64:\n"+enc+"\n",encoding="utf-8")
    rec.append({"file":p.name,"purpose":"strings/IOC/Base64 extraction","expected":["extract URLs/domains/IPs/email/paths","surface PowerShell/cmd strings","do not claim runtime behavior"]})

    p=OUT/"high_entropy.bin"; r=random.Random(424242)
    p.write_bytes(bytes(r.randrange(256) for _ in range(65536)))
    rec.append({"file":p.name,"purpose":"entropy/anomaly test","expected":["high entropy may be reported","entropy alone must not produce malware verdict"]})

    p=OUT/"suspicious_tokens.pdf"
    p.write_bytes(b'''%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n2 0 obj << /Type /Pages /Count 0 >> endobj\n3 0 obj << /S /URI /URI (https://malicious-domain.invalid/update) >> endobj\n4 0 obj << /Note (/JavaScript /Launch powershell.exe -EncodedCommand) >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n''')
    rec.append({"file":p.name,"purpose":"PDF identification/token/IOC test","expected":["detect PDF","surface URI and suspicious PDF tokens if supported","mark deep PDF coverage partial if unsupported"]})

    cc=compiler()
    if cc:
        c=OUT/"benign.c"; e=OUT/"benign_minimal.exe"; c.write_text(BENIGN)
        ok,err=compile_pe(cc,c,e)
        if ok: rec.append({"file":e.name,"purpose":"benign PE baseline","expected":["detect PE","do not invent injection capability","no malware verdict from PE type"]})
        else: print("[!] benign compile failed:",err)
        c2=OUT/"suspicious.c"; e2=OUT/"suspicious_imports.exe"; c2.write_text(PE.replace("__BYTES__",byte_array()))
        ok,err=compile_pe(cc,c2,e2,("wininet","advapi32"))
        if ok: rec.append({"file":e2.name,"purpose":"PE imports/capabilities/strings/IOCs/entropy","expected":["detect process-manipulation primitives","detect network imports","detect anti-debug import","detect registry-related primitive","extract reserved test IOCs","report capabilities, not observed behavior"],"safety":"Referenced suspicious APIs are never called by main()."})
        else: print("[!] suspicious PE compile failed:",err)
        for x in OUT.glob("*.c"): x.unlink()
    else:
        print("[!] MinGW-w64 compiler not found; PE fixtures skipped.")

    for x in rec:
        p=OUT/x["file"]; x["size"]=p.stat().st_size; x["sha256"]=digest(p)
    (OUT/"manifest.json").write_text(json.dumps(rec,indent=2),encoding="utf-8")
    print(f"[+] Created {len(rec)} fixtures in {OUT.resolve()}")
    for x in rec: print(" -",x["file"],":",x["purpose"])
    print("[!] PE fixtures are for static reading by ASTRA; do not execute them.")

if __name__=="__main__": main()
