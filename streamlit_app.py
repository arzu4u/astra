# streamlit_app.py
import streamlit as st
import pandas as pd
import plotly.express as px
import json
import tempfile
import os
from pathlib import Path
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
            result = analyze_file(tmp_path)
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
                df_ev.style.applymap(color_severity, subset=["Severity"]),
                use_container_width=True,
                hide_index=True,
            )
            st.caption(f"Total findings: {len(result.findings)}")
        else:
            st.info("No findings were produced by the completed checks.")

    # ========== STRUCTURE TAB ==========
    with tab_structure:
        if result.structure and "sections" in result.structure:
            sections = result.structure["sections"]
            st.subheader("Sections")
            # Entropy bar chart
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
                    labels={"entropy": "Entropy (0–8)", "name": "Section"},
                )
                st.plotly_chart(fig, use_container_width=True)

            # Permissions table
            perm_df = pd.DataFrame([
                {
                    "Section": sec["name"],
                    "Readable": sec.get("readable", False),
                    "Writable": sec.get("writable", False),
                    "Executable": sec.get("executable", False),
                    "Entropy": sec.get("entropy", 0),
                    "Raw Size": sec.get("raw_size", 0),
                }
                for sec in sections
            ])
            st.dataframe(perm_df, use_container_width=True, hide_index=True)
        else:
            st.info("No structural information available for this artifact.")

    # ========== CAPABILITIES TAB ==========
    with tab_capabilities:
        if result.capabilities:
            for cap in result.capabilities:
                with st.expander(f"**{cap.name}** (Confidence: {cap.confidence.value.upper()})", expanded=True):
                    st.markdown(f"*{cap.description}*")
                    st.markdown("**Evidence:**")
                    for ev in cap.evidence:
                        st.code(ev, language="text")
                    st.caption(" Capability ≠ observed runtime behavior")
        else:
            st.info("No capabilities inferred.")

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
        if result.metadata:
            meta = result.metadata
            meta_items = []
            if "compilation_timestamp_utc" in meta and meta["compilation_timestamp_utc"]:
                meta_items.append(("Compilation timestamp", meta["compilation_timestamp_utc"]))
            if "certificate_table_present" in meta:
                meta_items.append(("Certificate table", "Present" if meta["certificate_table_present"] else "Not present"))
            if "overlay_size" in meta and meta["overlay_size"] > 0:
                meta_items.append(("Overlay data", f"{meta['overlay_size']} bytes at offset {meta.get('overlay_offset', 'unknown')}"))
            if "checksum_matches" in meta:
                meta_items.append(("Checksum", "Valid" if meta["checksum_matches"] else "Mismatch"))
            if "pdb_path" in meta and meta["pdb_path"]:
                meta_items.append(("PDB path", meta["pdb_path"]))
            if meta_items:
                for k, v in meta_items:
                    st.text(f"{k}: {v}")
            else:
                st.caption("No additional metadata.")
        else:
            st.info("No metadata available.")

    # ========== AI TAB ==========
    with tab_ai:
        st.subheader("Local AI Interpretation")
        st.caption("Uses Ollama to interpret selected evidence from this analysis.")
        col_model, col_button = st.columns([3, 1])
        with col_model:
            model = st.text_input("Model", value="llama3.2:3b", key="ai_model")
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
        if show_raw_json:
            st.json(result.to_dict())
        else:
            st.info("Enable 'Show raw JSON' in the sidebar to view the full analysis result.")

else:
    st.info(" Upload a file to begin analysis.")

# Footer
st.divider()
st.caption("ASTRA performs deterministic static analysis. It does **not** execute files or make network requests.")
