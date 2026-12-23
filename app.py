# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
import os
import sys
import time
import datetime
import threading
import subprocess
import warnings
import difflib
import streamlit as st
import streamlit.components.v1 as components
import polars as pl

from core.services.case_service import CaseService
from core.services.audit_service import AuditExportService
from core.services.qa_service import ForensicQAService

warnings.filterwarnings("ignore", category=DeprecationWarning)
try:
    from langchain_core._api.deprecation import LangChainDeprecationWarning
    warnings.filterwarnings("ignore", category=LangChainDeprecationWarning)
except ImportError:
    pass

try:
    from langchain_chroma import Chroma
except ImportError:
    from langchain_community.vectorstores import Chroma

# Package imports from core
from core.utils import (
    print_developer_info,
    select_folder,
    get_chroma_storage_dir,
    list_past_forensic_sessions,
    safe_chromadb_cleanup,
    get_installed_ollama_models,
    detect_hardware,
    log_pipeline_error,
    register_global_exception_handlers
)
from core.ingestion import ingest_forensic_evidence
from core.rule_indexer import sync_threat_rules, load_sigma_db, get_sigma_db_status
from core.llm_engine import refresh_ollama_connection, analyze_logs, OpenStageTracker
from core.pre_filter import build_threat_patterns

register_global_exception_handlers()
print_developer_info()

st.set_page_config(
    page_title="AE Forensic AI Engine",
    page_icon="🔎",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Premium Dark Theme & Glassmorphism CSS Engine
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Outfit:wght@500;600;700;800&family=Fira+Code:wght@400;500&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    
    /* Modern Glassmorphic Hero Banner */
    .hero-banner {
        background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 45%, #312e81 100%);
        border: 1px solid rgba(99, 102, 241, 0.35);
        border-radius: 16px;
        padding: 24px 30px;
        margin-bottom: 20px;
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        position: relative;
        overflow: hidden;
    }
    .hero-title {
        font-family: 'Outfit', sans-serif;
        font-size: 2.2rem;
        font-weight: 800;
        background: linear-gradient(90deg, #ffffff 0%, #cbd5e1 50%, #818cf8 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 4px;
        letter-spacing: -0.5px;
    }
    .hero-subtitle {
        color: #94a3b8;
        font-size: 0.95rem;
        font-weight: 400;
        margin-bottom: 16px;
    }
    .badge-pill {
        background: rgba(255, 255, 255, 0.08);
        border: 1px solid rgba(255, 255, 255, 0.15);
        color: #e2e8f0;
        padding: 5px 14px;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 500;
        display: inline-flex;
        align-items: center;
        margin-right: 8px;
        margin-bottom: 8px;
        backdrop-filter: blur(8px);
    }

    /* Executive KPI Stat Cards */
    .kpi-card {
        background: rgba(30, 41, 59, 0.65);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        padding: 14px 18px;
        backdrop-filter: blur(10px);
        transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
    }
    .kpi-card:hover {
        transform: translateY(-2px);
        border-color: rgba(99, 102, 241, 0.5);
        box-shadow: 0 6px 20px rgba(99, 102, 241, 0.15);
    }
    .kpi-label {
        color: #94a3b8;
        font-size: 0.74rem;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        font-weight: 600;
    }
    .kpi-value {
        color: #f8fafc;
        font-size: 1.2rem;
        font-weight: 700;
        font-family: 'Outfit', sans-serif;
        margin-top: 3px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }

    /* Custom Streamlit Tabs Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background: rgba(15, 23, 42, 0.7);
        padding: 6px 10px;
        border-radius: 12px;
        border: 1px solid rgba(255, 255, 255, 0.1);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 8px;
        padding: 8px 18px;
        font-weight: 600;
        font-size: 0.9rem;
        color: #94a3b8;
        transition: all 0.2s ease;
    }
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%) !important;
        color: #ffffff !important;
        box-shadow: 0 4px 14px rgba(79, 70, 229, 0.4);
    }

    /* Primary Buttons */
    .stButton>button[kind="primary"] {
        background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%) !important;
        border: none !important;
        border-radius: 10px !important;
        font-weight: 600 !important;
        box-shadow: 0 4px 15px rgba(79, 70, 229, 0.35) !important;
        transition: all 0.2s ease !important;
    }
    .stButton>button[kind="primary"]:hover {
        transform: translateY(-1px) !important;
        box-shadow: 0 6px 20px rgba(79, 70, 229, 0.5) !important;
    }

    /* Code and Pre blocks */
    code, pre {
        font-family: 'Fira Code', monospace !important;
    }
</style>
""", unsafe_allow_html=True)

# Initialize Session States to prevent UI flickering
if 'vectorstore' not in st.session_state:
    st.session_state.vectorstore = None
if 'db_dir' not in st.session_state:
    st.session_state.db_dir = None
if 'chat_history' not in st.session_state:
    st.session_state.chat_history = []
if 'active_case_id' not in st.session_state:
    try:
        from core.services.case_service import CaseService
        cs = CaseService()
        c = cs.get_or_create_case(case_name="Active Incident Investigation")
        st.session_state.active_case_id = c.case_id
    except Exception:
        st.session_state.active_case_id = f"CASE_{datetime.datetime.now(datetime.UTC).strftime('%Y%m%d_%H%M%S')}"

if 'qa_chat_history' not in st.session_state:
    st.session_state.qa_chat_history = []
if 'custom_qa_db_dir' not in st.session_state:
    st.session_state.custom_qa_db_dir = ""
if 'analysis_report' not in st.session_state:
    st.session_state.analysis_report = None
if 'selected_other_folders' not in st.session_state:
    st.session_state.selected_other_folders = []
if 'is_analyzing' not in st.session_state:
    st.session_state.is_analyzing = False
if 'completed_stage_timings' not in st.session_state:
    st.session_state.completed_stage_timings = []
if 'agent_telemetry_matrix' not in st.session_state:
    st.session_state.agent_telemetry_matrix = []
if 'phase1_complete' not in st.session_state:
    st.session_state.phase1_complete = False
if 'evtx_findings' not in st.session_state:
    st.session_state.evtx_findings = None
if 'evtx_memory_batches' not in st.session_state:
    st.session_state.evtx_memory_batches = []
if 'evtx_qa_chunks' not in st.session_state:
    st.session_state.evtx_qa_chunks = []
if 'evtx_case_context' not in st.session_state:
    st.session_state.evtx_case_context = ""
if 'run_phase2_mode' not in st.session_state:
    st.session_state.run_phase2_mode = False
if 'qa_indexing_status' not in st.session_state:
    st.session_state.qa_indexing_status = {
        "status": "idle",  # "idle", "indexing", "completed", "error"
        "current": 0,
        "total": 0,
        "percent": 0,
        "error_msg": "",
        "db_dir": ""
    }
if 'specialist_agent_outputs' not in st.session_state:
    st.session_state.specialist_agent_outputs = []

# ==========================================
# --- SIDEBAR: OPTIONS & CONFIGURATION ---
# ==========================================
with st.sidebar:
    st.title("🛡️ Configuration Panel")
    st.markdown("Set threat engines and local LLM binding parameters:")
    
    # 1. Detection Engine Options (Clean Toggle Switches in Sidebar)
    st.subheader("🎯 Detection & Threat Engines")
    enable_sigma = st.toggle("Enable Sigma HQ Rule Engine (3,000+ Rules)", value=True, disabled=st.session_state.is_analyzing)
    enable_yara = st.toggle("Enable YARA String Engine (File Paths / LOLBins)", value=True, disabled=st.session_state.is_analyzing)
    enable_prefilter = st.toggle("Enable Python Threat Pre-Filter Engine", value=True, disabled=st.session_state.is_analyzing)
    
    st.markdown("---")
    
    # 2. Local LLM Tuning & Binding (Heterogeneous Dual-Model Setup)
    st.subheader("🧠 Local LLM Settings")
    ollama_url = st.text_input("Ollama Base URL", value="http://localhost:11434", disabled=st.session_state.is_analyzing)
    available_models = get_installed_ollama_models(ollama_url)
    
    # Lead Synthesis & Chatbot Model (Drafter)
    drafter_default_idx = 0
    for idx, m in enumerate(available_models):
        if "qwen3.5:9b-mlx" in m.lower():
            drafter_default_idx = idx
            break
        elif "qwen3.5" in m.lower():
            drafter_default_idx = idx
            break

    model_name = st.selectbox(
        "Lead Synthesis & Chat Model (Master Report Drafter)", 
        options=available_models if available_models else ["qwen3.5:9b-mlx"], 
        index=drafter_default_idx if available_models else 0, 
        disabled=st.session_state.is_analyzing,
        help="High-capacity model (e.g., qwen3.5:9b-mlx) used for Master Report narrative synthesis and Q&A Chatbot."
    )

    # Lead Verifier & Auditor Model (Adversarial Quality Check)
    verifier_default_idx = 0
    for idx, m in enumerate(available_models):
        if "notmythos" in m.lower():
            verifier_default_idx = idx
            break
        elif any(v_kw in m.lower() for v_kw in ["foundation", "reasoning", "sec", "deepseek", "14b", "8b", "llama3"]):
            verifier_default_idx = idx
            break

    verifier_model_name = st.selectbox(
        "Lead Verifier & Auditor Model (Adversarial Quality Assurance)",
        options=available_models if available_models else ["CyberCrew/notmythos-8b:latest"],
        index=verifier_default_idx if available_models else 0,
        disabled=st.session_state.is_analyzing,
        help="Specialized cybersecurity reasoning model (e.g., CyberCrew/notmythos-8b:latest) used by LangGraph Verifier Node for independent adversarial completeness and citation audits."
    )
    
    # Specialist Sub-Agent Extraction Model
    sub_agent_default_idx = 0
    for idx, m in enumerate(available_models):
        if "qwen2.5-coder:3b" in m.lower():
            sub_agent_default_idx = idx
            break
        elif any(fast in m.lower() for fast in ["coder", "qwen2.5-coder", "3b", "7b"]):
            sub_agent_default_idx = idx
            break

    map_model_name = st.selectbox(
        "Sub-Agent Extraction Model (Fast Batch Processing)",
        options=available_models if available_models else ["qwen2.5-coder:3b"],
        index=sub_agent_default_idx if available_models else 0,
        disabled=st.session_state.is_analyzing,
        help="Lightweight, fast model (e.g. qwen2.5-coder:3b) used by the 5 Specialist Sub-Agents for high-speed evidence extraction."
    )

    # Dynamic Ollama Embedding Model Selectbox
    default_embed_idx = 0
    for idx, m in enumerate(available_models):
        if "bge-m3" in m.lower():
            default_embed_idx = idx
            break
        elif any(emb in m.lower() for emb in ["nomic-embed", "embed", "mxbai", "snowflake"]):
            default_embed_idx = idx
            break

    embed_model_name = st.selectbox(
        "Ollama Embedding Model", 
        options=available_models if available_models else ["bge-m3:latest"],
        index=default_embed_idx if available_models else 0,
        disabled=st.session_state.is_analyzing,
        help="Local model used for vector retrieval and background Q&A indexing."
    )

    st.caption("🔒 **Hard Temperature Lock:** `0.0` (Strict Evidentiary Grounding)")

    enable_bg_qa_indexing = st.toggle(
        "Enable Background Chatbot Q&A Embedding Indexing", 
        value=True, 
        disabled=st.session_state.is_analyzing,
        help="Background vector embedding for ChromaDB Q&A vectorstore."
    )

    enable_verification = st.checkbox(
        "Enable Dual-Model LangGraph Verification & Audit Loop",
        value=True,
        disabled=st.session_state.is_analyzing,
        help="Runs the independent Verifier Node to audit tool citations, host coverage, and event completeness."
    )

    if st.button("🧹 Flush Ollama VRAM & Free RAM", use_container_width=True, disabled=st.session_state.is_analyzing, help="Instantly unmounts all loaded LLM models from Ollama VRAM/RAM to free up system memory."):
        try:
            from core.llm_engine import unload_ollama_vram
            unload_ollama_vram(ollama_url=ollama_url, model_name=model_name)
            unload_ollama_vram(ollama_url=ollama_url, model_name=map_model_name)
            unload_ollama_vram(ollama_url=ollama_url, model_name=verifier_model_name)
            unload_ollama_vram(ollama_url=ollama_url, model_name=embed_model_name)
            import gc
            gc.collect()
            st.success("✅ Flushed all models from Ollama VRAM & RAM!")
            time.sleep(1.0)
            st.rerun()
        except Exception as err:
            st.error(f"VRAM Flush error: {err}")

    st.markdown("---")
    st.subheader("🗄️ Database Vector Store Status")
    
    # Evidence Database
    st.markdown("**Evidence Database**")
    idx_info = st.session_state.get('qa_indexing_status', {})
    if idx_info.get("status") == "indexing":
        st.sidebar.info(f"🔄 **Vector Indexing:** {idx_info.get('current', 0):,}/{idx_info.get('total', 0):,} chunks ({idx_info.get('percent', 0)}%)")
        st.sidebar.progress(idx_info.get('percent', 0) / 100.0)
    elif idx_info.get("status") == "completed":
        st.sidebar.success(f"✅ ChromaDB Active ({idx_info.get('total', 0):,} chunks ready for Chatbot)")
    elif st.session_state.get('vectorstore') is not None:
        try:
            doc_count = st.session_state.vectorstore._collection.count()
            st.sidebar.metric("🗄️ ChromaDB Indexed Documents", f"{doc_count:,}")
            if doc_count == 0:
                st.sidebar.warning("⚠️ ChromaDB is empty! Run data ingestion to populate vector database.")
            else:
                st.sidebar.success(f"✅ ChromaDB Active ({doc_count:,} chunks ready for Chatbot)")
        except Exception as e:
            st.sidebar.error(f"ChromaDB Status Check Error: {e}")
    else:
        st.sidebar.info("ℹ️ Evidence Vector Store not yet loaded.")
        
    # Threat Intelligence Database (Sigma / YARA)
    st.markdown("**Threat Intelligence Database**")
    sigma_status = get_sigma_db_status()
    if sigma_status.get("active", False):
        st.sidebar.success("✅ Sigma & YARA Threat DB Active (15,995+ Rules)")
    else:
        st.sidebar.info("ℹ️ Threat DB will build on first execution.")
    
    st.markdown("---")
    
    # 3. Hardware Architecture Telemetry
    st.subheader("⚙️ System Architecture")
    hardware_status = detect_hardware()
    st.markdown(f"**Engine:** {hardware_status}")
    
    st.markdown("---")
    
    # 4. Pre-Flight & Maintenance Utilities
    st.subheader("⚖️ Pre-Flight & Maintenance")
    if st.button("Weigh Playbook Folder", use_container_width=True, disabled=st.session_state.is_analyzing):
        from core.llm_engine import load_playbook_rules
        rules_text = load_playbook_rules()
        char_len = len(rules_text)
        token_est = char_len // 2.5
        st.info(f"📚 Playbook Payload: ~{token_est:,.0f} tokens ({char_len:,} chars)")

    if st.button("🧹 Clear Active UI Session", use_container_width=True, disabled=st.session_state.is_analyzing, help="Resets current session UI variables. All historical databases in Analysis_Database and all saved reports in reports/ are preserved on disk!"):
        with st.spinner("Resetting active UI session state..."):
            status_msg = safe_chromadb_cleanup()
            st.session_state.vectorstore = None
            st.session_state.db_dir = None
            st.session_state.chat_history = []
            st.session_state.qa_chat_history = []
            st.session_state.analysis_report = None
            st.session_state.custom_qa_db_dir = ""
            st.session_state.completed_stage_timings = []
            st.session_state.agent_telemetry_matrix = []
            st.session_state.phase1_complete = False
            st.session_state.evtx_findings = None
            st.session_state.evtx_memory_batches = []
            st.session_state.evtx_qa_chunks = []
            st.session_state.evtx_case_context = ""
            st.session_state.run_phase2_mode = False
            st.success("🧹 Active UI session reset. All historical ChromaDB databases and saved reports remain 100% preserved on disk.")

    st.markdown("---")

    # 5. Active Learning & False Positive Feedback Loop
    with st.expander("🎓 Active Learning: Report False Positive", expanded=False):
        st.caption("Add approved benign processes, event IDs, users, paths, or IPs directly to `playbooks/Knowledge.yaml` to continuously train & improve AI threat detection accuracy.")
        fp_item = st.text_input("Item to Exclude (e.g. 7036, SolarWinds.exe, C:\\Backup\\script.bat, svc_monitoring):", key="fp_item_input")
        fp_cat = st.selectbox("Category:", ["Event ID", "Process", "Path / Script", "User Account", "IP / Host", "Generic Noise Rule"], key="fp_cat_input")
        fp_reason = st.text_input("Reason / Analyst Note (Optional):", placeholder="Approved service state change noise / corporate script", key="fp_reason_input")
        if st.button("➕ Learn False Positive", use_container_width=True):
            if fp_item.strip():
                from core.utils import add_learned_false_positive
                ok, msg = add_learned_false_positive(fp_item.strip(), category=fp_cat, reason=fp_reason.strip())
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)
            else:
                st.warning("⚠️ Please enter an item value to exclude.")

# ==========================================
# --- MAIN PANEL: FULL-WIDTH DATA INPUT DASHBOARD ---
# ==========================================
st.markdown(f"""
<div class="hero-banner">
    <div class="hero-title">🔎 AE Forensic AI Engine</div>
    <div class="hero-subtitle">Air-Gapped, Privacy-Preserving Intelligence & Multi-Agent Forensic Investigation Platform</div>
    <div>
        <span class="badge-pill">🔒 100% Local & Air-Gapped</span>
        <span class="badge-pill">🎯 15,685 Threat Rules Active</span>
        <span class="badge-pill">⚡ 5 Specialist Sub-Agents</span>
        <span class="badge-pill">🧠 Dual-Model Engine</span>
        <span class="badge-pill">{hardware_status}</span>
    </div>
</div>
""", unsafe_allow_html=True)

# 5 Executive KPI Stat Cards
col_k1, col_k2, col_k3, col_k4, col_k5 = st.columns(5)
with col_k1:
    st.markdown("""
    <div class="kpi-card">
        <div class="kpi-label">Threat Engine</div>
        <div class="kpi-value">15,685 Rules</div>
    </div>
    """, unsafe_allow_html=True)
with col_k2:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Sub-Agent Extraction</div>
        <div class="kpi-value">{map_model_name}</div>
    </div>
    """, unsafe_allow_html=True)
with col_k3:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Lead Drafter</div>
        <div class="kpi-value">{model_name}</div>
    </div>
    """, unsafe_allow_html=True)
with col_k4:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Lead Verifier</div>
        <div class="kpi-value">{verifier_model_name}</div>
    </div>
    """, unsafe_allow_html=True)
with col_k5:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Embedding Engine</div>
        <div class="kpi-value">{embed_model_name}</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

tab1, tab2, tab_review, tab3, tab4 = st.tabs([
    "🚀 Incident Analysis Pipeline", 
    "📝 Master Forensic Report", 
    "🛡️ Analyst Review & Triage",
    "💬 Interactive Evidence Q&A",
    "🛠️ Live Telemetry & Streaming Debug"
])

# Shared placeholders for Tab 4 streaming & telemetry
with tab4:
    st.subheader("🛠️ Live Telemetry, Agent Brain & Streaming Debug")
    st.caption("Real-time LLM report streaming, domain specialist sub-agent extractions, EVTX analysis, and multi-agent performance matrices.")
    
    # 1. EVTX Specialist Agent Identified Findings
    if st.session_state.get('evtx_findings'):
        findings_data = st.session_state.evtx_findings or {}
        agent_analysis = findings_data.get('agent_analysis', '')
        if agent_analysis:
            with st.expander("🛡️ **EVTX Specialist Agent Identified Findings & Evidence Context**", expanded=True):
                st.markdown(agent_analysis)

    # 2. All Domain Specialist Sub-Agents Identified Findings
    if st.session_state.get('specialist_agent_outputs') and not st.session_state.is_analyzing:
        st.markdown("### 🔍 Domain Specialist Sub-Agents Identified Findings & Evidence Context")
        st.caption("Detailed evidence extraction produced by each specialist agent from ingested data:")
        
        agent_outputs = st.session_state.specialist_agent_outputs
        agent_tabs = st.tabs([item['agent_name'] for item in agent_outputs])
        for tab, item in zip(agent_tabs, agent_outputs):
            with tab:
                st.markdown(f"**Domain:** `{item['domain'].upper()}` | **Payload:** `{item['chars']:,} chars` | **Duration:** `{item['duration']:.2f}s` | **Model:** `{item['model']}`")
                st.markdown("---")
                st.markdown(item['findings'])
        st.divider()

    # 3. Persistent Multi-Agent Telemetry & Execution Timing Matrix
    if st.session_state.get('completed_stage_timings') and not st.session_state.is_analyzing:
        st.markdown("### 📡 Multi-Agent Execution Telemetry & Stage Timings")
        for line in st.session_state.completed_stage_timings:
            st.markdown(line)
        st.divider()
        
        if st.session_state.get('agent_telemetry_matrix'):
            st.markdown("### ⚡ Multi-Agent Execution Time & Performance Telemetry Matrix")
            md_table = [
                "| Agent Name | Status | Execution Duration | Telemetry Payload | Model Assigned |",
                "|---|---|---|---|---|",
            ]
            total_dur = 0.0
            total_chars = 0
            for m in st.session_state.agent_telemetry_matrix:
                dur = m.get('duration', 0.0)
                chars = m.get('chars', 0)
                total_dur += dur
                total_chars += chars
                md_table.append(f"| **{m['name']}** | {m['status']} | ⏱️ `{dur:.2f}s` | `{chars:,} chars` | `{m['model']}` |")

            tot_mins = int(total_dur // 60)
            tot_secs = total_dur % 60
            tot_dur_str = f"`{tot_mins}m {tot_secs:.1f}s` ({total_dur:.1f}s)"
            md_table.append(f"| **🏆 TOTAL PIPELINE EXECUTION TIME** | ✅ **COMPLETED** | **{tot_dur_str}** | **`{total_chars:,} chars`** | `All Models Combined` |")

            st.markdown("\n".join(md_table))
            st.info(f"⏱️ **Total Multi-Agent Pipeline Execution Time:** `{tot_mins} minutes {tot_secs:.1f} seconds` (Total cumulative agent duration: `{total_dur:.1f}s`) | Total evidence payload processed: `{total_chars:,} chars`")
            st.divider()

    telemetry_status_box = st.empty()
    debug_ingestion_box = st.empty()
    st.markdown("### 📡 Live Master Report Stream")
    stream_box = st.empty()

@st.dialog("🤖 Pre-Flight AI Model Selection Confirmation")
def confirm_models_dialog(lead_model, verifier_model, sub_model, embed_model):
    st.markdown("Please review and confirm your multi-model AI configuration before starting the forensic analysis pipeline:")
    st.divider()
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown(f"**⚡ Sub-Agent Extraction Model:**\n`{sub_model}`")
        st.caption("Used by the 5 Specialist Sub-Agents for high-speed evidence extraction.")
        st.markdown(f"**🔍 Embedding Model:**\n`{embed_model}`")
        st.caption("Local model for vector retrieval & evidence search.")
    with col_b:
        st.markdown(f"**🧠 Lead Drafter Model:**\n`{lead_model}`")
        st.caption("High-capacity model used for Master Report synthesis & Q&A.")
        st.markdown(f"**🛡️ Lead Verifier Model:**\n`{verifier_model}`")
        st.caption("Cybersecurity reasoning model for adversarial quality assurance.")
    
    st.divider()
    
    col_confirm, col_cancel = st.columns(2)
    with col_confirm:
        if st.button("✅ Confirm & Start Analysis", type="primary", use_container_width=True):
            st.session_state.is_analyzing = True
            st.rerun()
    with col_cancel:
        if st.button("❌ Change Models", use_container_width=True):
            st.rerun()

# --- TAB 1: PIPELINE CONTROL ---
with tab1:
    st.subheader("⏱️ 1. Incident Timeframe (Global Filter)")
    st.markdown("Set the known incident window. Data outside this window is immediately dropped to guarantee high-density 100% ingestion.")
    
    col_start, col_end = st.columns(2)
    with col_start:
        start_date = st.date_input("Start Date", value=None, disabled=st.session_state.is_analyzing)
        start_time = st.time_input("Start Time (UTC)", value=datetime.time(0, 0), disabled=st.session_state.is_analyzing)
    with col_end:
        end_date = st.date_input("End Date", value=None, disabled=st.session_state.is_analyzing)
        end_time = st.time_input("End Time (UTC)", value=datetime.time(23, 59), disabled=st.session_state.is_analyzing)
        
    global_start = f"{start_date} {start_time}" if start_date else None
    global_end = f"{end_date} {end_time}" if end_date else None

    st.markdown("---")

    st.subheader("📂 2. Evidence Inputs (CSV Files & Directories)")
    st.markdown("Upload all forensic CSV evidence files (EVTX, MFT, LNK, JumpLists, Registry, ShellBags, Prefetch, AmCache, ShimCache):")
    
    uploaded_evidence_files = st.file_uploader(
        "Upload Evidence CSV Files:", 
        type=["csv"], 
        accept_multiple_files=True,
        disabled=st.session_state.is_analyzing,
        help="All uploaded files will be auto-categorized into EVTX, Execution, MFT, LNK, or Registry based on column signatures."
    )
    
    st.markdown("**OR** Select Evidence Data Directories (Recursive):")
    col_btn_o, col_txt_o = st.columns([1, 3])
    with col_btn_o:
        if st.button("📁 Browse Evidence Directory", use_container_width=True, disabled=st.session_state.is_analyzing):
            chosen = select_folder(prompt_text="Select Evidence Directory")
            if chosen and chosen not in st.session_state.selected_other_folders:
                st.session_state.selected_other_folders.append(chosen)
                st.rerun()
    with col_txt_o:
        manual_folder_o = st.text_input(
            "Paste Evidence Folder Path:", 
            placeholder="/Users/investigator/Desktop/Forensic_CSV_Exports",
            label_visibility="collapsed",
            disabled=st.session_state.is_analyzing,
            key="manual_other_folder"
        )
        if manual_folder_o and st.button("Add Evidence Path", disabled=st.session_state.is_analyzing):
            if os.path.exists(manual_folder_o) and manual_folder_o not in st.session_state.selected_other_folders:
                st.session_state.selected_other_folders.append(manual_folder_o)
                st.rerun()

    if st.session_state.selected_other_folders:
        st.markdown("**:blue[Selected Evidence Directories:]**")
        for idx, folder in enumerate(st.session_state.selected_other_folders):
            col_f, col_del = st.columns([4, 1])
            col_f.code(folder, language="text")
            if col_del.button("❌", key=f"del_other_{idx}", disabled=st.session_state.is_analyzing):
                st.session_state.selected_other_folders.pop(idx)
                st.rerun()

    st.markdown("---")

    # Case Context & Intelligence Injector
    st.subheader("📌 Case Intelligence & Investigation Context")
    case_context = st.text_area(
        "Optional Case Notes (Hostname, Compromised IP/Domain, Suspect User, Attack Vector, Incident Response Ticket):",
        placeholder="Target Host: WIN-SERVER01 (192.168.1.50). Suspect malicious execution via powershell.exe downloading ransomware payload.",
        height=100,
        disabled=st.session_state.is_analyzing
    )

    st.markdown("---")

    # Master Execution Trigger (Locked during analysis)
    if st.session_state.is_analyzing:
        st.button("⏳ Forensic Analysis Execution in Progress... (Controls Locked)", disabled=True, use_container_width=True)
        st.info("⚡ **Forensic Analysis Pipeline is currently executing.** UI controls are locked. Live execution telemetry renders below.")
    else:
        if st.button("🚀 Start Forensic Analysis", type="primary", use_container_width=True):
            has_files = bool(uploaded_evidence_files) or bool(st.session_state.selected_other_folders)
            if not has_files:
                st.warning("⚠️ Please upload CSV files or select an evidence directory before running analysis.")
                st.stop()
            confirm_models_dialog(model_name, verifier_model_name, map_model_name, embed_model_name)

    # Telemetry and Progress UI elements placed DIRECTLY AFTER the Start Button
    if st.session_state.is_analyzing:
        progress_bar = st.progress(0)
        status_text = st.empty()
        st.divider()
        tab1_telemetry_box = st.empty()
        tab1_stream_box = st.empty()

        class MultiUIPlaceholder:
            def __init__(self, *placeholders):
                self.placeholders = [p for p in placeholders if p is not None]
            def info(self, msg):
                for p in self.placeholders:
                    try: p.info(msg)
                    except Exception: pass
            def markdown(self, text):
                for p in self.placeholders:
                    try: p.markdown(text)
                    except Exception: pass
            def empty(self):
                for p in self.placeholders:
                    try: p.empty()
                    except Exception: pass

        dual_stream_box = MultiUIPlaceholder(tab1_stream_box, stream_box)

        # Initialize Open Stage Tracker (Open on screen, NO dropdown container!)
        stage_tracker = OpenStageTracker(tab1_telemetry_box)

        try:
            # Ensure global incident timeframe window is explicitly prepended to case_context for all specialist agents
            if global_start and global_end:
                timeframe_header = f"INCIDENT TIMEFRAME WINDOW: {global_start} to {global_end}"
                if timeframe_header not in (case_context or ""):
                    case_context = (timeframe_header + "\n\n" + case_context) if case_context else timeframe_header

            # --- STAGE 1: Threat Intelligence & Delta Rule Engine ---
            stage_tracker.start_stage("Stage 1/5: Threat Intelligence & SIMD Rule Engine")

            # Connect to Ollama
            engine = refresh_ollama_connection(model_name, embed_model_name, ollama_url, map_model_name=map_model_name, verifier_model_name=verifier_model_name)
            if engine["status"] != "connected":
                st.error(f"🛑 Ollama Connection Failed: {engine['status']}")
                st.stop()
            
            # --- PRE-FLIGHT: Auto-Sync Threat Rules (Delta Sync) ---
            sigma_db = None
            if enable_sigma or enable_yara:
                sync_result = sync_threat_rules(
                    ollama_url=ollama_url,
                    embed_model=embed_model_name,
                    ui_status=telemetry_status_box.empty(),
                    enable_sigma=enable_sigma,
                    enable_yara=enable_yara
                )
                sigma_db = load_sigma_db(ollama_url=ollama_url, embed_model=embed_model_name)
                
            # --- PRE-FLIGHT: Compile Threat Intelligence Regex ---
            threat_regex = None
            if enable_prefilter:
                threat_regex = build_threat_patterns(case_context=case_context)
                
            stage_tracker.end_stage()

            # --- STAGE 2: UNIFIED EVIDENCE INGESTION & AUTO-CATEGORIZATION ---
            stage_tracker.start_stage("Stage 2/5: Unified Evidence Ingestion & Auto-Categorization")
            
            successful_files = []
            skipped_files = []
            file_previews = {}
            parsing_debug_logs = []
            all_memory_batches = []
            all_chunks_for_qa = []
            
            if not st.session_state.db_dir:
                st.session_state.db_dir = get_chroma_storage_dir()
            
            evidence_queue = []
            
            if uploaded_evidence_files:
                for file in sorted(uploaded_evidence_files, key=lambda x: x.name.lower()):
                    evidence_queue.append((file.name, file, True))
                                
            if st.session_state.selected_other_folders:
                for folder_path in st.session_state.selected_other_folders:
                    for root, _, files in os.walk(folder_path):
                        for file_name in files:
                            if file_name.lower().endswith('.csv'):
                                full_path = os.path.join(root, file_name)
                                evidence_queue.append((file_name, full_path, False))
            
            if evidence_queue:
                status_text.markdown("**:blue[⚡ Ingesting & Auto-Categorizing Forensic Evidence Files...]**")
                for idx, (file_name, file_obj, is_upload) in enumerate(evidence_queue):
                    status_text.markdown(f"**:blue[⚡ Ingesting ({idx+1}/{len(evidence_queue)}): `{file_name}`...]**")
                    progress_bar.progress(int(((idx + 1) / max(1, len(evidence_queue))) * 60))
                    
                    result = ingest_forensic_evidence(
                        file_obj=file_obj,
                        file_name=file_name,
                        is_upload=is_upload,
                        threat_regex=threat_regex,
                        enable_prefilter=enable_prefilter,
                        case_context=case_context,
                        global_start=global_start,
                        global_end=global_end,
                        force_category=None
                    )
                    
                    if result['status'] == 'success':
                        cat_label = result['category'].upper()
                        successful_files.append(f"{file_name} [{cat_label}]")
                        parsing_debug_logs.append(result['debug_info'])
                        file_previews[file_name] = result['chunks'][:3]
                        all_memory_batches.extend(result['batches'])
                        all_chunks_for_qa.extend(result['chunks'])
                    else:
                        skipped_files.append(f"{file_name} ({result.get('error', 'Error')})")

            stage_tracker.end_stage()

            with debug_ingestion_box.container():
                with st.expander("📊 Ingestion & Parsing Debug Telemetry", expanded=True):
                    col_success, col_skip = st.columns(2)
                    with col_success:
                        st.markdown(f"**:green[Successfully Parsed ({len(successful_files)})]**")
                        for f in successful_files:
                            st.markdown(f"- ✅ `{f}`")
                    with col_skip:
                        st.markdown(f"**:red[Skipped / Rejected ({len(skipped_files)})]**")
                        if not skipped_files:
                            st.markdown("- None")
                        for f in skipped_files:
                            st.markdown(f"- ❌ `{f}`")
                    
                    st.divider()
                    st.markdown("**:orange[⚡ Vectorized Pre-Filter Parsing Telemetry:]**")
                    if parsing_debug_logs:
                        for dbg in parsing_debug_logs:
                            st.code(dbg.get('summary', ''), language="text")
                    
                    st.divider()
                    st.markdown("**:blue[👀 3-Chunk Preview Per File:]**")
                    if file_previews:
                        for filename, previews in file_previews.items():
                            st.markdown(f"📄 **Source:** `{filename}`")
                            for idx, doc in enumerate(previews):
                                st.code(doc.page_content, language="text")
                    else:
                        st.write("No valid data was chunked.")
                        
            if not all_memory_batches:
                st.warning("⚠️ No valid forensic evidence found in the files provided.")
                st.stop()                
            
            # DEFINITIVE Phase 1+2 Combined Data Diagnostic
            from collections import Counter
            cat_counts = Counter(b.get('category', 'unknown') if isinstance(b, dict) else 'legacy' for b in all_memory_batches)
            print(f"\n[FINAL MERGED DATA] 🔗 Total: {len(all_memory_batches):,} memory batches | {len(all_chunks_for_qa):,} QA chunks")
            print(f"[FINAL MERGED DATA] 📊 Per-category breakdown going to analyze_logs():")
            for cat, cnt in sorted(cat_counts.items()):
                print(f"  → {cat.upper()}: {cnt} batches")
            
            status_text.markdown(f"**:blue[✅ Ingestion Complete — {len(all_memory_batches):,} In-Memory Batches Formed]**")
            progress_bar.progress(70) 
            
            # Async Background Thread: Index all forensic evidence into single 'analysis_data' ChromaDB
            def _background_embed_qa(chunks, db_dir, embeddings_obj):
                try:
                    if not chunks:
                        return
                        
                    analysis_db_dir = os.path.join(db_dir, "analysis_data")
                    os.makedirs(analysis_db_dir, exist_ok=True)
                    
                    vstore = Chroma(
                        collection_name="analysis_data_collection",
                        embedding_function=embeddings_obj,
                        persist_directory=analysis_db_dir
                    )
                    
                    total = len(chunks)
                    batch_size = 25  # Resilient sub-batching to prevent Ollama disconnects
                    
                    st.session_state.qa_indexing_status = {
                        "status": "indexing",
                        "current": 0,
                        "total": total,
                        "percent": 0,
                        "error_msg": "",
                        "db_dir": analysis_db_dir
                    }
                    print(f"\n[Q&A Indexer] 🚀 Starting ChromaDB Vector Indexing for {total:,} chunks -> {analysis_db_dir}", flush=True)

                    for i in range(0, total, batch_size):
                        b = chunks[i : i + batch_size]
                        max_retries = 3
                        for attempt in range(max_retries):
                            try:
                                vstore.add_documents(b)
                                break
                            except Exception as batch_err:
                                print(f"[Q&A Indexer] ⚠️ Batch {i//batch_size + 1} attempt {attempt+1} error: {batch_err}. Retrying...", flush=True)
                                if attempt == max_retries - 1:
                                    raise batch_err
                                time.sleep(1.5 * (attempt + 1))
                        
                        curr = min(i + batch_size, total)
                        pct = int((curr / total) * 100)
                        st.session_state.qa_indexing_status["current"] = curr
                        st.session_state.qa_indexing_status["percent"] = pct
                        print(f"[Q&A Indexer] 🔄 Progress: {curr:,}/{total:,} chunks indexed ({pct}%)...", flush=True)
                        time.sleep(0.05)
                        
                    st.session_state.vectorstore = Chroma(
                        collection_name="analysis_data_collection",
                        embedding_function=embeddings_obj,
                        persist_directory=analysis_db_dir
                    )
                    st.session_state.qa_indexing_status["status"] = "completed"
                    st.session_state.qa_indexing_status["percent"] = 100
                    print(f"[Q&A Indexer] ✅ Single Unified ChromaDB ('analysis_data') created: {total:,} total chunks indexed -> {analysis_db_dir}\n", flush=True)
                except Exception as qa_err:
                    print(f"[Q&A Indexer] ⚠️ Background indexing error: {qa_err}", flush=True)
                    st.session_state.qa_indexing_status["status"] = "error"
                    st.session_state.qa_indexing_status["error_msg"] = str(qa_err)

            # Phase 2 & 3: Direct In-Memory High-Speed Multi-Agent AI Report Generation
            status_text.markdown("**:orange[🧠 Multi-Agent AI Engine generating Master Report...]**")
            progress_bar.progress(80)
            
            try:
                report_output = analyze_logs(
                    vectorstore=st.session_state.vectorstore,
                    llm=engine["llm"],
                    case_context=case_context,
                    ui_placeholder=stream_box,
                    sigma_db=sigma_db,
                    in_memory_batches=all_memory_batches,
                    map_llm=engine["map_llm"],
                    verifier_llm=engine.get("verifier_llm"),
                    verifier_model_name=verifier_model_name,
                    telemetry_placeholder=tab1_telemetry_box,
                    stage_tracker=stage_tracker,
                    ollama_url=ollama_url,
                    embed_model_name=embed_model_name,
                    enable_verification=enable_verification
                )
                
                st.session_state.analysis_report = report_output
                progress_bar.progress(100)
                status_text.markdown("**:green[🎉 Forensic Analysis Complete — Master Report Available in Tab 2]**")
                
                # Instantly unload Ollama models from GPU VRAM to ensure Ollama stops background activity immediately
                from core.llm_engine import unload_ollama_vram
                unload_ollama_vram(ollama_url=ollama_url, model_name=model_name)
                unload_ollama_vram(ollama_url=ollama_url, model_name=map_model_name)
                if verifier_model_name:
                    unload_ollama_vram(ollama_url=ollama_url, model_name=verifier_model_name)
                time.sleep(1.0)

                # Sequential Non-Compete Background Indexing: Index Q&A database AFTER LLM finishes
                if all_chunks_for_qa:
                    bg_thread = threading.Thread(
                        target=_background_embed_qa, 
                        args=(all_chunks_for_qa, st.session_state.db_dir, engine["embeddings"])
                    )
                    from streamlit.runtime.scriptrunner import add_script_run_ctx
                    add_script_run_ctx(bg_thread)
                    bg_thread.daemon = True
                    bg_thread.start()
                    print(f"[Q&A Indexer] 🔄 Background vector indexing initiated post-synthesis...")
                
                # --- AUTO-ARCHIVE COPY OF REPORT ALONGSIDE CHROMADB STORAGE & REPORTS FOLDER ---
                if st.session_state.db_dir and os.path.exists(st.session_state.db_dir):
                    auto_report_path = os.path.join(st.session_state.db_dir, "Master_Forensic_Report.md")
                    try:
                        with open(auto_report_path, "w", encoding="utf-8") as rf:
                            rf.write(report_output)
                        print(f"[Auto-Archive] ✅ Master Forensic Report auto-saved to {auto_report_path}")
                    except Exception as save_err:
                        print(f"[Auto-Archive Warning] Could not auto-save to DB dir: {save_err}")

                reports_dir = os.path.join(os.getcwd(), "reports")
                os.makedirs(reports_dir, exist_ok=True)
                timestamped_report_path = os.path.join(reports_dir, f"Forensic_Report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md")
                try:
                    with open(timestamped_report_path, "w", encoding="utf-8") as rf:
                        rf.write(report_output)
                    print(f"[Auto-Archive] ✅ Timestamped copy auto-saved to {timestamped_report_path}")
                except Exception as save_err:
                    print(f"[Auto-Archive Warning] Could not auto-save to reports dir: {save_err}")

                # Sync findings and Master Report to SQLite Case Database for Analyst Review & Triage Tab
                try:
                    active_cid = st.session_state.get('active_case_id', 'CASE_ACTIVE')
                    cs_report = CaseService()
                    cs_report.save_master_report(case_id=active_cid, report_text=report_output, passed_verification=True)
                    cs_report.sync_findings_from_report(case_id=active_cid, report_text=report_output)
                    print(f"[CaseService] 🛡️ Synced findings to Case '{active_cid}' for Analyst Triage.")
                except Exception as cs_err:
                    print(f"[CaseService Warning] Could not sync findings to DB: {cs_err}")

                st.divider()
                st.success(f"🎉 **Master Forensic Investigation Report Generated Successfully!**\n\n💾 **Auto-Saved Copy Stored:** `{auto_report_path}`\n\n👉 **Please navigate to Tab 2 ('📝 Master Forensic Report') above to view your full report.**")
                
            except Exception as exec_err:
                err_file = log_pipeline_error(exec_err, context_msg="Forensic Pipeline Execution Failure")
                st.error(f"🛑 Pipeline Execution Error: {exec_err}")
                if err_file:
                    st.markdown(f"🚨 **Diagnostic Error Log File Generated:** [`{os.path.basename(err_file)}`](file://{err_file})")
                    with st.expander("🔍 View Error Stack Trace & Diagnostic Logs", expanded=True):
                        try:
                            with open(err_file, "r", encoding="utf-8") as ef:
                                st.code(ef.read(), language="text")
                        except Exception:
                            pass
        finally:
            st.session_state.is_analyzing = False

# --- TAB 2: MASTER REPORT ---
with tab2:
    st.subheader("📝 Master Forensic Investigation Report")
    
    # Auto-recover report from active db_dir if session state was cleared
    if not st.session_state.analysis_report and st.session_state.db_dir:
        saved_file = os.path.join(st.session_state.db_dir, "Master_Forensic_Report.md")
        if os.path.exists(saved_file):
            try:
                with open(saved_file, "r", encoding="utf-8") as sf:
                    st.session_state.analysis_report = sf.read()
            except Exception:
                pass

    if st.session_state.analysis_report:
        st.download_button(
            "📥 Download Master Forensic Report (.md)", 
            data=st.session_state.analysis_report, 
            file_name=f"Forensic_Report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
            mime="text/markdown",
            key="tab2_top_download_report_btn"
        )
        st.markdown("---")
        st.markdown(st.session_state.analysis_report)
        st.markdown("---")
        st.download_button(
            "📥 Download Master Forensic Report (.md)", 
            data=st.session_state.analysis_report, 
            file_name=f"Forensic_Report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
            mime="text/markdown",
            key="tab2_bottom_download_report_btn"
        )
        
        st.markdown("---")
        # --- RAW FINAL SYNTHESIS AGENT PAYLOAD MONITORING EXPANDER ---
        raw_payload = getattr(st.session_state, 'synthesis_prompt_payload', None)
        if not raw_payload and st.session_state.db_dir:
            payload_log_file = os.path.join(st.session_state.db_dir, "synthesis_prompt_payload.log")
            if os.path.exists(payload_log_file):
                try:
                    with open(payload_log_file, "r", encoding="utf-8", errors="replace") as pf:
                        raw_payload = pf.read()
                except Exception:
                    pass

        with st.expander("🔍 View Raw Lead Synthesis Prompt Payload (Data Fed to Final AI)", expanded=False):
            if raw_payload:
                st.markdown(f"**Payload Size:** `{len(raw_payload):,} characters` (~`{len(raw_payload)//4:,} tokens`) | **Source:** Sub-Agent `.md` Reports + ChromaDB Context + Threat Playbooks")
                st.code(raw_payload, language="markdown")
            else:
                st.info("Raw prompt payload log unavailable for this session.")
    else:
        st.info("No report generated yet. Run the analysis in Tab 1 first.")

# --- TAB REVIEW: ANALYST REVIEW, TRIAGE & AUDIT EXPORT ---
with tab_review:
    st.subheader("🛡️ Forensic Analyst Review, Triage & Audit Workspace")
    st.caption("Inspect AI findings side-by-side with immutable raw CSV records, annotate/triage indicators, track report revisions, and generate court-ready audit bundles.")

    import importlib
    import core.services.case_service
    importlib.reload(core.services.case_service)
    from core.services.case_service import CaseService

    cs = CaseService()
    cases = cs.list_cases()
    case_ids = [c.case_id for c in cases] if cases else []
    
    current_case_id = st.session_state.get('active_case_id')
    if not current_case_id and case_ids:
        current_case_id = case_ids[0]
        st.session_state.active_case_id = current_case_id

    col_case_sel, col_case_info = st.columns([2, 2])
    with col_case_sel:
        if case_ids:
            selected_idx = case_ids.index(current_case_id) if current_case_id in case_ids else 0
            chosen_case_id = st.selectbox("📂 Active Case Workspace", options=case_ids, index=selected_idx, key="triage_active_case_select")
            if chosen_case_id != st.session_state.get('active_case_id'):
                st.session_state.active_case_id = chosen_case_id
                st.rerun()
        else:
            st.info("No cases registered in database yet.")

    with col_case_info:
        active_case = cs.get_case(st.session_state.get('active_case_id', ''))
        if active_case:
            st.markdown(f"**Investigator:** `{active_case.investigator}` | **Created:** `{active_case.created_at_utc}`")

    target_case_id = st.session_state.get('active_case_id')
    if target_case_id:
        # Dynamic Metric KPIs
        metrics = cs.get_finding_metrics(target_case_id)
        latest_report = cs.get_latest_master_report(target_case_id)

        m1, m2, m3, m4, m5, m6 = st.columns(6)
        m1.metric("Total Findings", metrics["TOTAL"])
        m2.metric("Pending Review", metrics["UNREVIEWED"])
        m3.metric("Approved", metrics["APPROVED"])
        m4.metric("False Positives", metrics["REJECTED_FP"])
        m5.metric("Downgraded", metrics["DOWNGRADED"])
        m6.metric("Need Evidence", metrics["REQUIRES_EVIDENCE"])

        if latest_report and latest_report.is_stale:
            st.warning(f"⚠️ **Report Out-of-Sync (Stale)**: One or more findings were triaged or modified after Master Report `{latest_report.report_id}` was generated (Last sync: {latest_report.last_sync_timestamp}). Metrics above reflect analyst ground truth.")

        st.markdown("---")

        # Triage Filter & View
        col_f1, col_f2 = st.columns([2, 2])
        with col_f1:
            status_filter = st.selectbox(
                "Filter Findings by Status",
                options=["ALL", "UNREVIEWED", "APPROVED", "REJECTED_FP", "DOWNGRADED", "REQUIRES_EVIDENCE"],
                index=0,
                key="finding_status_filter"
            )
        with col_f2:
            st.markdown("<br>", unsafe_allow_html=True)
            filter_val = None if status_filter == "ALL" else status_filter

        findings = cs.get_case_findings(target_case_id, review_status_filter=filter_val)
        
        if not findings and target_case_id:
            # Auto-sync findings from active report or latest saved report
            rep_text = st.session_state.get('analysis_report', '')
            if not rep_text:
                latest_rpt = cs.get_latest_master_report(target_case_id)
                if latest_rpt and latest_rpt.markdown_body:
                    rep_text = latest_rpt.markdown_body
            if not rep_text and os.path.exists("reports"):
                r_files = sorted([os.path.join("reports", f) for f in os.listdir("reports") if f.endswith(".md")], reverse=True)
                if r_files:
                    try:
                        with open(r_files[0], "r", encoding="utf-8") as rf:
                            rep_text = rf.read()
                    except Exception:
                        pass
            if rep_text and hasattr(cs, 'sync_findings_from_report'):
                cs.sync_findings_from_report(target_case_id, rep_text)
                findings = cs.get_case_findings(target_case_id, review_status_filter=filter_val)
                metrics = cs.get_finding_metrics(target_case_id)
        
        if findings:
            st.markdown(f"### 📋 Case Findings & Raw Evidence Inspector ({len(findings)} items)")
            for f in findings:
                sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFORMATIONAL": "⚪"}.get(f.severity.upper(), "⚪")
                status_badge = {
                    "UNREVIEWED": "⏳ UNREVIEWED",
                    "APPROVED": "✅ APPROVED",
                    "REJECTED_FP": "🚫 REJECTED (FALSE POSITIVE)",
                    "DOWNGRADED": "⬇️ DOWNGRADED",
                    "REQUIRES_EVIDENCE": "❓ REQUIRES EVIDENCE"
                }.get(f.review_status, f.review_status)

                with st.expander(f"{sev_icon} **[{f.severity}]** {f.title} — *Status:* `{status_badge}`", expanded=(f.review_status == "UNREVIEWED")):
                    st.markdown(f"**MITRE ATT&CK:** `{f.mitre_attack}` | **Confidence:** `{f.confidence}` | **Finding ID:** `{f.finding_id}`")
                    st.markdown(f"**Description:** {f.description}")
                    
                    if f.reviewed_at_utc:
                        st.caption(f"Reviewed by **{f.reviewed_by}** at {f.reviewed_at_utc}")

                    st.markdown("##### 🔍 Linked Raw Evidence Records")
                    if f.evidence_ids:
                        total_ev_count = len(f.evidence_ids)
                        
                        # Evidence Pagination
                        page_key = f"ev_page_{f.finding_id}"
                        if page_key not in st.session_state:
                            st.session_state[page_key] = 0

                        current_page = st.session_state[page_key]
                        page_size = 5
                        max_pages = max(1, (total_ev_count + page_size - 1) // page_size)

                        ev_records, _ = cs.get_evidence_records_by_ids(
                            f.evidence_ids,
                            limit=page_size,
                            offset=current_page * page_size
                        )

                        col_p1, col_p2, col_p3 = st.columns([1, 2, 1])
                        with col_p1:
                            if current_page > 0:
                                if st.button("⬅️ Previous", key=f"prev_{f.finding_id}"):
                                    st.session_state[page_key] = current_page - 1
                                    st.rerun()
                        with col_p2:
                            st.caption(f"Showing records {current_page * page_size + 1}-{min((current_page + 1) * page_size, total_ev_count)} of {total_ev_count} (Page {current_page + 1}/{max_pages})")
                        with col_p3:
                            if (current_page + 1) < max_pages:
                                if st.button("Next ➡️", key=f"next_{f.finding_id}"):
                                    st.session_state[page_key] = current_page + 1
                                    st.rerun()

                        for ev in ev_records:
                            with st.container():
                                st.markdown(f"🔹 **`{ev.evidence_id}`** | Host: `{ev.hostname}` | User: `{ev.username}` | Timestamp: `{ev.timestamp_utc}` | Event ID: `{ev.event_id or 'N/A'}`")
                                with st.expander(f"Raw CSV Row #{ev.original_row_number} & SHA-256 Proof", expanded=False):
                                    st.code(ev.raw_record_json, language="json")
                                    st.caption(f"Record Hash: `{ev.record_sha256}` | Source File Hash: `{ev.source_file_sha256}`")
                    else:
                        st.info("No discrete evidence IDs linked to this finding.")

                    st.markdown("##### ✍️ Examiner Triage & Governance")
                    with st.form(key=f"triage_form_{f.finding_id}"):
                        status_options = ["UNREVIEWED", "APPROVED", "REJECTED_FP", "DOWNGRADED", "REQUIRES_EVIDENCE"]
                        cur_status_idx = status_options.index(f.review_status) if f.review_status in status_options else 0
                        
                        new_status = st.selectbox(
                            "Triage Decision",
                            options=status_options,
                            index=cur_status_idx,
                            key=f"status_select_{f.finding_id}"
                        )
                        new_notes = st.text_area(
                            "Analyst Notes & Rationale",
                            value=f.analyst_notes,
                            placeholder="Enter investigator observations, false positive justification, or required next steps...",
                            key=f"notes_{f.finding_id}"
                        )
                        examiner_name = st.text_input(
                            "Examiner Signature / Badge ID",
                            value=f.reviewed_by or (active_case.investigator if active_case else "Lead Forensic Examiner"),
                            key=f"examiner_{f.finding_id}"
                        )
                        submit_triage = st.form_submit_button("💾 Save Finding Triage Decision", use_container_width=True)
                        if submit_triage:
                            cs.update_finding_triage(
                                finding_id=f.finding_id,
                                review_status=new_status,
                                analyst_notes=new_notes,
                                reviewed_by=examiner_name
                            )
                            st.success(f"Finding `{f.finding_id}` triage decision saved to SQLite.")
                            st.rerun()
        else:
            st.info("No findings matching the selected filter in this case.")

        st.markdown("---")

        # --- REPORT REVISIONS & VISUAL DIFF VIEWER ---
        st.markdown("### 📊 Master Report Version History & Visual Diff")
        report_history = cs.get_report_history(target_case_id)
        if len(report_history) >= 2:
            col_v1, col_v2 = st.columns(2)
            v_options = [f"v{r.version} ({r.created_at_utc}) - {r.report_id}" for r in report_history]
            with col_v1:
                base_idx = st.selectbox("Baseline Revision", options=range(len(v_options)), format_func=lambda i: v_options[i], index=1)
            with col_v2:
                compare_idx = st.selectbox("Comparison Revision", options=range(len(v_options)), format_func=lambda i: v_options[i], index=0)

            base_text = report_history[base_idx].markdown_body.splitlines()
            comp_text = report_history[compare_idx].markdown_body.splitlines()

            diff_html = difflib.HtmlDiff().make_file(
                base_text, comp_text,
                fromdesc=f"Baseline ({v_options[base_idx]})",
                todesc=f"Comparison ({v_options[compare_idx]})",
                context=True,
                numlines=3
            )
            components.html(diff_html, height=450, scrolling=True)
        elif len(report_history) == 1:
            st.info(f"Master Report v{report_history[0].version} ({report_history[0].created_at_utc}) is the only version generated so far. Subsequent synthesis or analyst edits will show visual side-by-side diffs here.")
        else:
            st.info("No report versions available for diff comparison.")

        st.markdown("---")

        # --- COURT-READY AUDIT BUNDLE EXPORTER ---
        st.markdown("### 📦 Court-Ready Forensic Audit Bundle Exporter")
        st.caption("Packages all evidence manifests, row-level immutable ledgers, findings triage logs, verification runs, and final reports into a cryptographically sealed `.zip` archive.")

        col_b1, col_b2 = st.columns([2, 2])
        with col_b1:
            if st.button("📦 Generate & Seal Audit Bundle", use_container_width=True, key="btn_build_audit_bundle"):
                with st.spinner("Compiling manifest, computing internal SHA-256 hashes, and sealing ZIP archive..."):
                    try:
                        exporter = AuditExportService()
                        bundle_meta = exporter.build_audit_bundle(case_id=target_case_id)
                        st.session_state.latest_audit_bundle = bundle_meta
                        st.success(f"✅ Audit bundle sealed successfully!")
                    except Exception as e:
                        st.error(f"Failed to generate audit bundle: {e}")

        if st.session_state.get('latest_audit_bundle'):
            bundle = st.session_state.latest_audit_bundle
            st.markdown(f"**ZIP Archive:** `{bundle['zip_filename']}`")
            st.markdown(f"**External Checksum (SHA-256):** `{bundle['zip_sha256']}`")
            st.caption(f"Generated at {bundle['generated_at_utc']} | Total bundled files: {bundle['total_files']}")

            if os.path.exists(bundle['zip_filepath']):
                with open(bundle['zip_filepath'], "rb") as zf:
                    st.download_button(
                        label=f"⬇️ Download Sealed Audit Bundle ({bundle['zip_filename']})",
                        data=zf.read(),
                        file_name=bundle['zip_filename'],
                        mime="application/zip",
                        use_container_width=True,
                        key="download_audit_bundle_btn"
                    )

# --- TAB 3: INTERACTIVE EVIDENCE Q&A (CHATGPT / GEMINI STYLE CONVERSATIONAL BOT) ---
with tab3:
    col_qtitle, col_qclear = st.columns([3, 1])
    with col_qtitle:
        st.subheader("💬 Interactive Evidence Q&A ChatBot")
    with col_qclear:
        if st.button("🗑️ Clear Chat History", use_container_width=True, key="clear_qa_chat_btn"):
            st.session_state.qa_chat_history = []
            st.rerun()

    st.caption("Conversational AI retrieval grounded in the Master Investigation Report, SQLite Evidence Ledger, and ChromaDB vectorstores.")

    # --- LIVE VECTOR INDEXING STATUS BANNER ---
    idx_info = st.session_state.get('qa_indexing_status', {})
    if idx_info.get("status") == "indexing":
        st.info(f"🔄 **Vector Indexing In Progress:** Embedding `{idx_info.get('current', 0):,}` of `{idx_info.get('total', 0):,}` evidence chunks ({idx_info.get('percent', 0)}%) into ChromaDB for deep Q&A semantic search. You can ask questions immediately—queries are grounded in the Evidence Ledger and Master Report while vector indexing finishes.")
        st.progress(idx_info.get('percent', 0) / 100.0)
    elif idx_info.get("status") == "completed":
        st.success(f"✅ **ChromaDB Vector Indexing Complete:** All `{idx_info.get('total', 0):,}` evidence chunks are indexed and ready for deep semantic Q&A.")
    elif idx_info.get("status") == "error":
        st.warning(f"⚠️ **Vector Indexing Interrupted:** `{idx_info.get('current', 0):,}`/`{idx_info.get('total', 0):,}` chunks indexed before disconnect. Note: The Chatbot remains fully operational using the SQLite Evidence Ledger and Master Report.")

    # --- SESSION & CASE SCOPE SELECTOR ---
    active_case_id = st.session_state.get('active_case_id')
    target_db_dir = st.session_state.db_dir if st.session_state.db_dir and os.path.exists(st.session_state.db_dir) else ""

    past_sessions = list_past_forensic_sessions()
    session_options = {}
    if target_db_dir:
        session_options["Active Current Session"] = target_db_dir
    for s_name, s_path in past_sessions:
        lbl = f"Historical: {s_name}"
        if lbl not in session_options:
            session_options[lbl] = s_path

    col_s1, col_s2 = st.columns([2, 2])
    with col_s1:
        if session_options:
            sel_lbl = st.selectbox(
                "📂 Evidence Database Session",
                options=list(session_options.keys()),
                key="qa_session_selector"
            )
            target_db_dir = session_options[sel_lbl]
        else:
            st.info(f"Active Case Scope: `{active_case_id or 'Default Case'}` (Using SQLite Evidence Ledger)")

    with col_s2:
        st.markdown(f"**Target Model:** `{model_name}` | **Embedding:** `{embed_model_name}`")

    # Load VectorStore if present in chosen folder
    active_vstore = None
    if target_db_dir and os.path.exists(target_db_dir):
        try:
            from core.llm_engine import refresh_ollama_connection
            eng = refresh_ollama_connection(model_name, embed_model_name, ollama_url, map_model_name=map_model_name)
            if eng.get("embeddings"):
                analysis_db = os.path.join(target_db_dir, "analysis_data")
                if os.path.exists(analysis_db) and os.path.exists(os.path.join(analysis_db, "chroma.sqlite3")):
                    active_vstore = Chroma(collection_name="analysis_data_collection", persist_directory=analysis_db, embedding_function=eng["embeddings"])
                elif os.path.exists(os.path.join(target_db_dir, "chroma.sqlite3")):
                    active_vstore = Chroma(persist_directory=target_db_dir, embedding_function=eng["embeddings"])
        except Exception:
            pass

    st.markdown("---")

    # --- PERSISTENT QUICK PROMPTS TOOLBAR ---
    st.markdown("##### ⚡ Quick Forensic Prompts")
    p_col1, p_col2, p_col3 = st.columns(3)
    p_col4, p_col5, p_col6 = st.columns(3)

    clicked_prompt = None
    with p_col1:
        if st.button("🏢 Compromised Hosts", use_container_width=True, key="quick_p1"):
            clicked_prompt = "What are the verified compromised hostnames, computer names, and users in this incident?"
    with p_col2:
        if st.button("🔑 Failed Logons (4625)", use_container_width=True, key="quick_p2"):
            clicked_prompt = "Summarize all failed logon bursts (EID 4625), failure codes, and target accounts."
    with p_col3:
        if st.button("📂 Accessed Files & Shares", use_container_width=True, key="quick_p3"):
            clicked_prompt = "What sensitive files, documents, and network UNC shares were accessed via LNK files and JumpLists?"
    with p_col4:
        if st.button("⚡ Executions & LOLBins", use_container_width=True, key="quick_p4"):
            clicked_prompt = "Which executables, scripts, or LOLBin processes were run according to Prefetch/PECmd and Event Logs?"
    with p_col5:
        if st.button("👤 Impacted User Accounts", use_container_width=True, key="quick_p5"):
            clicked_prompt = "Provide a list of user accounts impacted in this attack."
    with p_col6:
        if st.button("🛡️ Critical Findings", use_container_width=True, key="quick_p6"):
            clicked_prompt = "List all confirmed critical and high severity findings with their MITRE ATT&CK techniques."

    st.markdown("---")

    # --- CHAT CONTAINER ---
    chat_container = st.container()

    with chat_container:
        if not st.session_state.qa_chat_history:
            st.info("💡 Type a question in the box below or click any of the quick prompt buttons above to query the evidence ledger.")

        for msg in st.session_state.qa_chat_history:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])
                if msg.get("docs"):
                    with st.expander(f"🔍 Ground Truth Evidence Sources ({len(msg['docs'])} items)"):
                        for d in msg["docs"]:
                            src_name = d.get("source", "Evidence Source") if isinstance(d, dict) else "Evidence Source"
                            content = d.get("content", str(d)) if isinstance(d, dict) else str(d)
                            st.markdown(f"**`{src_name}`**")
                            st.code(content, language="text")

    # Handle Input from Chat Input Box or Clicked Suggestion Button
    user_text = st.chat_input("Ask an investigative question about the evidence dataset...", key="qa_chat_input_field")
    prompt_to_process = clicked_prompt or user_text

    if prompt_to_process:
        # 1. Immediately render user's message
        with st.chat_message("user"):
            st.markdown(prompt_to_process)
        st.session_state.qa_chat_history.append({"role": "user", "content": prompt_to_process})

        # 2. Process with Assistant
        with st.chat_message("assistant"):
            with st.spinner(f"🧠 Querying forensic evidence ledger & reasoning via `{model_name}`..."):
                try:
                    qa_service = ForensicQAService(ollama_url=ollama_url)
                    answer_text, evidence_sources = qa_service.answer_question(
                        query=prompt_to_process,
                        case_id=active_case_id,
                        session_dir=target_db_dir,
                        model_name=model_name,
                        vectorstore=active_vstore,
                        active_report_text=st.session_state.get('analysis_report', ''),
                        specialist_outputs=st.session_state.get('specialist_agent_outputs'),
                        chat_history=st.session_state.qa_chat_history[:-1]
                    )
                    st.markdown(answer_text)
                    if evidence_sources:
                        with st.expander(f"🔍 Ground Truth Evidence Sources ({len(evidence_sources)} items)"):
                            for s in evidence_sources[:10]:
                                st.markdown(f"**`{s['source']}`**")
                                st.code(s['content'], language="text")

                    st.session_state.qa_chat_history.append({
                        "role": "assistant",
                        "content": answer_text,
                        "docs": evidence_sources
                    })
                except Exception as e:
                    err_text = f"🛑 Chatbot execution error: {e}"
                    st.error(err_text)
                    st.session_state.qa_chat_history.append({
                        "role": "assistant",
                        "content": err_text,
                        "docs": []
                    })
        st.markdown("---")