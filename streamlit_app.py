# streamlit_app.py
import streamlit as st
import pandas as pd
import plotly.express as px
import json
import tempfile
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))      # works without "pip install -e ."

from astra.core.pipeline import analyze_file
from astra.ai.local_llm import interpret

# ---------- Page config ----------
st.set_page_config(
    page_title="ASTRA Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------- Hard limits ----------
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

# ---------- Helper functions ----------
def severity_counts(findings):
    """Return counts by severity."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.severity.value.upper()
        if sev in counts:
            counts[sev] += 1
    return counts

def top_findings(findings, n=3):
    """Return top n findings by severity (critical > high > medium > low > info)."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_f = sorted(findings, key=lambda f: order.get(f.severity.value.upper(), 99))
    return sorted_f[:n]

# ---------- Sidebar ----------
with st.sidebar:
    st.header(" Options")
    show_raw_json = st.checkbox("Show raw JSON", value=False)
    st.markdown("---")
    st.caption("ASTRA v0.1 – deterministic static analysis")
    st.caption("No network requests are made.")

# ---------- Main area ----------
st.title(" ASTRA — Deep Static Artifact Intelligence")
st.markdown("*Analyze files without executing them. Extract structure, capabilities, indicators, and anomalies.*")

uploaded_file = st.file_uploader(
    "Drop a file here or click to browse",
    type=None,
    accept_multiple_files=False,
)

if uploaded_file is not None:
    # Check file size
    if uploaded_file.size > MAX_FILE_SIZE:
        st.error(f"File exceeds the {MAX_FILE_SIZE//(1024*1024)} MB limit. Please upload a smaller file.")
        st.stop()

    # Preserve original filename
    original_filename = uploaded_file.name

    # Save to temporary file
    with tempfile.NamedTemporaryFile(delete=False, suffix=Path(original_filename).suffix) as tmp:
        tmp.write(uploaded_file.getvalue())
        tmp_path = tmp.name

    # Run analysis
    with st.spinner("Analyzing… (this may take a few seconds)"):
        try:
            result = analyze_file(tmp_path, display_name=original_filename)
        except Exception as e:
            st.error(f"Analysis failed: {e}")
            st.stop()
        finally:
            os.unlink(tmp_path)

    # ----- Artifact summary (always visible) -----
    artifact = result.artifact
    st.markdown(f"### {original_filename}")
    cols = st.columns(5)
    cols[0].metric("Type", artifact.detected_type.value)
    cols[1].metric("Size", f"{artifact.size_bytes:,} bytes")
    cols[2].metric("SHA256", artifact.sha256[:16] + "…" + artifact.sha256[-8:])
    # Assessment summary (from findings)
    counts = severity_counts(result.findings)
    total_sev = sum(counts.values())
    if total_sev == 0:
        assessment = "NO FINDINGS"
        color = "green"
    elif counts["CRITICAL"] > 0 or counts["HIGH"] > 0:
        assessment = "SUSPICIOUS"
        color = "red"
    elif counts["MEDIUM"] > 0:
        assessment = "CAUTION"
        color = "orange"
    else:
        assessment = "LOW RISK"
        color = "blue"
    cols[3].metric("Assessment", assessment, delta=None, delta_color="off")
    cols[4].metric("Analysis time", f"{result.analysis_duration_ms} ms")

    if result.errors:
        st.warning("  \n".join(f"⚠️ {e}" for e in result.errors))

    # ----- Tabs -----
    tab_overview, tab_evidence, tab_structure, tab_capabilities, tab_strings, tab_iocs, tab_metadata, tab_ai, tab_raw = st.tabs(
        ["Overview", "Evidence", "Structure", "Capabilities", "Strings", "IOCs", "Metadata", "AI", "Raw"]
    )

    # ========== OVERVIEW TAB ==========
    with tab_overview:
        col_left, col_right = st.columns([2, 1])

        with col_left:
            st.subheader("Top Findings")
            top = top_findings(result.findings, n=5)
            if top:
                for f in top:
                    sev = f.severity.value.upper()
                    color = "red" if sev in ("CRITICAL", "HIGH") else "orange" if sev == "MEDIUM" else "blue"
                    st.markdown(f"**{sev}** : {f.description}")
            else:
                st.info("No findings detected.")

        with col_right:
            st.subheader("Severity Breakdown")
            if total_sev > 0:
                df_sev = pd.DataFrame({
                    "Severity": list(counts.keys()),
                    "Count": list(counts.values())
                })
                df_sev = df_sev[df_sev["Count"] > 0]
                if not df_sev.empty:
                    st.bar_chart(df_sev.set_index("Severity"))
            else:
                st.caption("No findings to display.")

        st.divider()
        st.subheader("Analysis Limitations")
        limitations = [
            "Dynamic behavior: NOT OBSERVED",
            "Network behavior: NOT OBSERVED",
            "Reputation check: NOT PERFORMED",
            "YARA scan: NOT PERFORMED",
        ]
        for lim in limitations:
            st.caption(f"• {lim}")

    # ========== EVIDENCE TAB ==========
    with tab_evidence:
        if result.findings:
            df_ev = pd.DataFrame([
                {
                    "Severity": f.severity.value.upper(),
                    "Confidence": f.confidence.value.upper(),
                    "Description": f.description,
                    "Category": f.category,
                    "Source": f.evidence_kind,   # 'observed' or 'inferred'
                    "Location": f.location or "N/A",
                }
                for f in result.findings
            ])
            # Color coding for Severity
            def color_severity(val):
                colors = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue", "INFO": "green"}
                return f"background-color: {colors.get(val, 'white')}; color: black;"
            st.dataframe(
                df_ev.style.map(color_severity, subset=["Severity"]),
                use_container_width=True,
                hide_index=True,
            )
            st.caption(f"Total findings: {len(result.findings)}")
        else:
            st.info("No findings were produced by the completed checks.")

    # ========== STRUCTURE TAB ==========
    with tab_structure:
        struct_coverage = result.coverage.get("structure")
        artifact_type = artifact.detected_type.value

        if result.structure and "sections" in result.structure:
            sections = result.structure["sections"]
            st.subheader("Sections")

            df_sections = pd.DataFrame(sections)

            if not df_sections.empty:
                fig = px.bar(
                    df_sections,
                    x="name",
                    y="entropy",
                    color="entropy",
                    color_continuous_scale="RdBu_r",
                    range_color=[0, 8],
                    title="Section Entropy",
                    labels={
                        "entropy": "Entropy (0–8)",
                        "name": "Section",
                    },
                )
                st.plotly_chart(fig, use_container_width=True)

            perm_df = pd.DataFrame([
                {
                    "Section": sec.get("name", ""),
                    "Readable": sec.get("readable", False),
                    "Writable": sec.get("writable", False),
                    "Executable": sec.get("executable", False),
                    "Entropy": sec.get("entropy", 0),
                    "Raw Size": sec.get("raw_size", 0),
                }
                for sec in sections
            ])

            if not perm_df.empty:
                st.dataframe(
                    perm_df,
                    use_container_width=True,
                    hide_index=True,
                )

        elif artifact_type == "pdf" and result.structure:
            st.subheader("PDF Structure")

            for key, value in result.structure.items():
                if value in (None, "", [], {}):
                    continue

                label = key.replace("_", " ").title()

                if isinstance(value, (dict, list)):
                    st.markdown(f"**{label}**")
                    st.json(value)
                else:
                    st.text(f"{label}: {value}")

        elif result.structure:
            # Generic structure renderer for UNKNOWN, TEXT,
            # SCRIPT and future artifact types.
            st.subheader(f"{artifact_type.upper()} Structure")

            for key, value in result.structure.items():
                if value in (None, "", [], {}):
                    continue

                label = key.replace("_", " ").title()

                if isinstance(value, (dict, list)):
                    st.markdown(f"**{label}**")
                    st.json(value)

                elif key.endswith("_hex"):
                    st.markdown(f"**{label}**")
                    st.code(str(value), language="text")

                else:
                    st.text(f"{label}: {value}")

            if (
                struct_coverage
                and struct_coverage.value == "partial"
            ):
                st.caption(
                    "Partial structural coverage: ASTRA extracted "
                    "generic structural information, but no dedicated "
                    "deep parser is available for this artifact type."
                )

        elif (
            artifact_type == "pdf"
            and struct_coverage
            and struct_coverage.value == "partial"
        ):
            st.warning(
                "PDF object structure could not be fully parsed. "
                "PDF-specific fallback evidence may rely on "
                "lower-confidence raw byte-token scanning."
            )

        elif (
            struct_coverage
            and struct_coverage.value == "unsupported"
        ):
            st.info(
                "Structural analysis is unsupported for this "
                "artifact type."
            )

        elif (
            struct_coverage
            and struct_coverage.value == "failed"
        ):
            st.error("Structural analysis failed.")

        else:
            st.info(
                "No structural information was extracted "
                f"(coverage: "
                f"{struct_coverage.value if struct_coverage else 'unknown'})."
            )

    # ========== CAPABILITIES TAB ==========
    with tab_capabilities:
        cap_coverage = result.coverage.get("capabilities")

        if result.capabilities:
            for cap in result.capabilities:
                with st.expander(
                    f"**{cap.name}** "
                    f"(Confidence: {cap.confidence.value.upper()})",
                    expanded=True,
                ):
                    st.markdown(f"*{cap.description}*")
                    st.markdown("**Evidence:**")

                    for ev in cap.evidence:
                        st.code(ev, language="text")

                    st.caption(
                        "Capability ≠ observed runtime behavior"
                    )

        elif (
            cap_coverage
            and cap_coverage.value == "unsupported"
        ):
            st.info(
                "Capability inference is unsupported for this "
                "artifact type. This does not mean the artifact "
                "has no capabilities."
            )

        elif (
            cap_coverage
            and cap_coverage.value == "failed"
        ):
            st.error("Capability analysis failed.")

        elif (
            cap_coverage
            and cap_coverage.value == "partial"
        ):
            st.warning(
                "Capability analysis was partial; no supported "
                "capabilities were inferred from the available evidence."
            )

        else:
            st.info(
                "Capability analysis completed; no capabilities "
                "were inferred."
            )

    # ========== STRINGS TAB ==========
    with tab_strings:
        if result.strings:
            ascii_strings = result.strings.get("ascii", [])[:200]
            utf16_strings = result.strings.get("utf16le", [])[:200]
            st.subheader(f"ASCII strings (showing {len(ascii_strings)} of {len(result.strings.get('ascii', []))})")
            if ascii_strings:
                st.text("\n".join(ascii_strings))
            else:
                st.caption("No ASCII strings extracted.")
            st.subheader(f"UTF‑16LE strings (showing {len(utf16_strings)} of {len(result.strings.get('utf16le', []))})")
            if utf16_strings:
                st.text("\n".join(utf16_strings))
            else:
                st.caption("No UTF‑16LE strings extracted.")
        else:
            st.info("No strings extracted.")

    # ========== IOCS TAB ==========
    with tab_iocs:
        if any(result.iocs.values()):
            ioc_rows = []
            for ioc_type, values in result.iocs.items():
                for val in values:
                    ioc_rows.append({"Type": ioc_type.upper(), "Value": val})
            df_iocs = pd.DataFrame(ioc_rows)
            st.dataframe(df_iocs, use_container_width=True, hide_index=True)
            st.caption(f"Total IOCs: {len(df_iocs)}")
        else:
            st.info("No IOCs extracted.")

    # ========== METADATA TAB ==========
    with tab_metadata:
        meta_coverage = result.coverage.get("metadata")
        meta = result.metadata or {}
        artifact_type = artifact.detected_type.value

        if meta:
            st.subheader(f"{artifact_type.upper()} Metadata")

            for key, value in meta.items():
                if value in (None, "", [], {}):
                    continue

                label = key.replace("_", " ").title()

                if isinstance(value, (dict, list)):
                    st.markdown(f"**{label}**")
                    st.json(value)
                else:
                    st.text(f"{label}: {value}")

            if (
                meta_coverage
                and meta_coverage.value == "partial"
            ):
                if artifact_type == "pdf":
                    st.caption(
                        "PDF metadata coverage is partial because "
                        "the complete PDF object structure could not "
                        "be parsed."
                    )
                else:
                    st.caption(
                        "Metadata coverage is partial: ASTRA extracted "
                        "available generic metadata, but no dedicated "
                        "metadata parser is available for this type."
                    )

        elif (
            artifact_type == "pdf"
            and meta_coverage
            and meta_coverage.value == "partial"
        ):
            st.warning(
                "PDF metadata could not be fully parsed because "
                "the underlying object structure was unreadable."
            )

        elif (
            meta_coverage
            and meta_coverage.value == "unsupported"
        ):
            st.info(
                "Metadata extraction is unsupported for this "
                "artifact type."
            )

        elif (
            meta_coverage
            and meta_coverage.value == "failed"
        ):
            st.error("Metadata extraction failed.")

        else:
            st.info(
                "No metadata was extracted "
                f"(coverage: "
                f"{meta_coverage.value if meta_coverage else 'unknown'})."
            )

    # ========== AI TAB ==========
    with tab_ai:
        st.subheader("Local AI Interpretation")
        st.caption("Uses Ollama to interpret selected evidence from this analysis.")
        col_model, col_button = st.columns([3, 1])
        with col_model:
            model = st.selectbox(
                "Model",
                options=[
                    "phi3.5:latest",
                    "llama3.2:3b",
                    "deepseek-coder:6.7b",
                    "qwen2.5:7b",
                    "llama3.1:8b",
                    "gemma2:9b",
                    "codellama:7b",
                ],
                index=0,
                key="ai_model",
                help="Choose the local Ollama model used for interpretation.",
            )
        with col_button:
            run_ai = st.button("Interpret with AI", type="primary")

        if run_ai:
            with st.spinner("Contacting Ollama… (may take a while)"):
                try:
                    ai_text = interpret(result.to_dict(), model=model)
                    st.markdown("#### Interpretation")
                    st.markdown(ai_text)
                except Exception as e:
                    st.warning(f"AI interpretation failed: {e}")

    # ========== RAW TAB ==========
    with tab_raw:
        st.subheader("Raw Analysis Result")
        st.caption(
            "Complete normalized ASTRA analysis result. "
            "This is analysis output, not raw file contents."
        )
        st.json(result.to_dict())

else:
    st.info(" Upload a file to begin analysis.")

# Footer
st.divider()
st.caption("ASTRA performs deterministic static analysis. It does **not** execute files or make network requests.")
