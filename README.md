# ASTRA — Artifact Static Threat & Risk Analyzer



ASTRA is an open-source **static malware and artifact analysis** platform.

It helps security researchers, malware analysts, SOC analysts, and anyone interested in understanding suspicious files **without executing them**.

Instead of simply saying a file is "safe" or "malicious," ASTRA aims to explain **what the file contains, what capabilities it may have, and what evidence supports those findings.**

---

# Current Status

 **Work in Progress (Alpha)**

ASTRA is actively being developed.

The project is already functional and can analyze many types of files, but several components are still being improved and expanded.

---

# Current Features

Currently, ASTRA can:

- Analyze files without executing them
- Calculate file hashes (MD5, SHA1, SHA256)
- Identify file types
- Extract basic metadata
- Perform static artifact analysis
- Generate analysis reports
- Provide optional AI-assisted summaries (local LLMs)

Current limitations:

- File type identification is still being improved.
- Some artifact formats have limited support.
- Malware capability detection is still expanding.
- Additional analyzers are under development.

---

# Roadmap

The goal is to gradually turn ASTRA into a complete static artifact intelligence platform.

Planned features include:

- Improved file identification
- Better malware capability analysis
- PE (Windows Executable) analysis
- ELF (Linux Executable) analysis
- Office document analysis
- PDF analysis
- Archive analysis
- Script analysis
- IOC extraction improvements
- YARA integration
- MITRE ATT&CK mapping
- Richer security reports
- AI-assisted explanations
- Static source code security analysis (future)

---

# Installation

Clone the repository:

```bash
git clone https://github.com/<your-username>/astra.git
cd astra
```

Create a virtual environment:

Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows

```powershell
python -m venv .venv
.venv\Scripts\activate
```

Install dependencies:

```bash
python -m pip install -e ".[ui,dev]"
```

---

# Usage

Launch the Streamlit interface:

```bash
streamlit run streamlit_app.py
```

or run the command-line interface:

```bash
python cli.py <path_to_file>
```

Example:

```bash
python cli.py samples/example.exe
```

Generate JSON output:

```bash
python cli.py samples/example.exe --json
```

Use AI-assisted analysis (if configured):

```bash
python cli.py samples/example.exe --ai
```

---

# Sample Files

These files are intentionally included for testing ASTRA's static analysis capabilities.

They contain harmless examples of:

- Suspicious strings
- High entropy data
- Test indicators
- Simulated malware-like patterns

These files are **not real malware** and are provided solely for educational and testing purposes.

# Contributing

ASTRA is an open-source project and is under active development.

Bug reports, feature requests, suggestions, and contributions are always welcome.

---

The local LLM is optional. Deterministic analysis works without Ollama.
# License

This project is licensed under the **MIT License**.

See the `LICENSE` file for more information.


```

