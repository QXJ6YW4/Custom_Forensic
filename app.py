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
import streamlit as st
import polars as pl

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
    
    # Lead Synthesis & Chatbot Model
    model_name = st.selectbox(
        "Lead Synthesis & Chat Model (Master Report & Q&A)", 
        options=available_models if available_models else ["gemma4:latest"], 
        index=0 if available_models else 0, 
        disabled=st.session_state.is_analyzing,
        help="High-capacity model (e.g., gemma4:12b, llama3.1:8b) used for Master Report reasoning and Q&A Chatbot."
    )
    
    # Specialist Sub-Agent Extraction Model
    sub_agent_default_idx = 0
    for idx, m in enumerate(available_models):
        if any(fast in m.lower() for fast in ["qwen", "llama3.2", "mistral", "3b", "7b"]):
            sub_agent_default_idx = idx
            break

    map_model_name = st.selectbox(
        "Sub-Agent Extraction Model (Fast Batch Processing)",
        options=available_models if available_models else ["gemma4:latest"],
        index=sub_agent_default_idx if available_models else 0,
        disabled=st.session_state.is_analyzing,
        help="Lightweight, fast model (e.g. qwen2.5:7b, llama3.2:3b) used by the 5 Specialist Sub-Agents for high-speed evidence extraction."
    )

    # Dynamic Ollama Embedding Model Selectbox
    default_embed_idx = 0
    for idx, m in enumerate(available_models):
        if any(emb in m.lower() for emb in ["bge-m3", "nomic-embed", "embed", "mxbai", "snowflake"]):
            default_embed_idx = idx
            break

    embed_model_name = st.selectbox(
        "Ollama Embedding Model", 
        options=available_models if available_models else ["nomic-embed-text"],
        index=default_embed_idx if available_models else 0,
        disabled=st.session_state.is_analyzing,
        help="Local model used for vector retrieval and background Q&A indexing."
    )

    enable_bg_qa_indexing = st.toggle(
        "Enable Background Chatbot Q&A Embedding Indexing", 
        value=True, 
        disabled=st.session_state.is_analyzing,
        help="Background vector embedding for ChromaDB Q&A vectorstore."
    )

    enable_verification = st.checkbox(
        "Enable LangGraph Self-Correction & Completeness Audit Loop",
        value=True,
        disabled=st.session_state.is_analyzing,
        help="Runs the LangGraph Verifier Node to audit host coverage, event completeness, and table formatting with automatic revision loops."
    )

    if st.button("🧹 Flush Ollama VRAM & Free RAM", use_container_width=True, disabled=st.session_state.is_analyzing, help="Instantly unmounts all loaded LLM models from Ollama VRAM/RAM to free up system memory."):
        try:
            from core.llm_engine import unload_ollama_vram
            unload_ollama_vram(ollama_url=ollama_url, model_name=model_name)
            unload_ollama_vram(ollama_url=ollama_url, model_name=map_model_name)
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
    if st.session_state.get('vectorstore') is not None:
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

# 4 Executive KPI Stat Cards
col_k1, col_k2, col_k3, col_k4 = st.columns(4)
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
        <div class="kpi-label">Extraction Sub-Model</div>
        <div class="kpi-value">{map_model_name}</div>
    </div>
    """, unsafe_allow_html=True)
with col_k3:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Lead Synthesis Model</div>
        <div class="kpi-value">{model_name}</div>
    </div>
    """, unsafe_allow_html=True)
with col_k4:
    st.markdown(f"""
    <div class="kpi-card">
        <div class="kpi-label">Embedding Engine</div>
        <div class="kpi-value">{embed_model_name}</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

tab1, tab2, tab3, tab4 = st.tabs([
    "🚀 Incident Analysis Pipeline", 
    "📝 Master Forensic Report", 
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
def confirm_models_dialog(lead_model, sub_model, embed_model):
    st.markdown("Please review and confirm your AI model configuration before starting the forensic analysis pipeline:")
    st.divider()
    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown(f"**⚡ Sub-Agent Extraction Model:**\n`{sub_model}`")
        st.caption("Used by the 5 Specialist Sub-Agents for high-speed evidence extraction.")
    with col_b:
        st.markdown(f"**🧠 Lead Synthesis & Chat Model:**\n`{lead_model}`")
        st.caption("High-capacity model used for Master Report reasoning & Q&A Chatbot.")
    
    st.markdown(f"**🔍 Embedding Model:** `{embed_model}`")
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
            confirm_models_dialog(model_name, map_model_name, embed_model_name)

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
            engine = refresh_ollama_connection(model_name, embed_model_name, ollama_url, map_model_name=map_model_name)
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
                    
                    batch_size = 100
                    for i in range(0, len(chunks), batch_size):
                        b = chunks[i : i + batch_size]
                        vstore.add_documents(b)
                        
                    st.session_state.vectorstore = Chroma(
                        collection_name="analysis_data_collection",
                        embedding_function=embeddings_obj,
                        persist_directory=analysis_db_dir
                    )
                    print(f"[Q&A Indexer] ✅ Single Unified ChromaDB ('analysis_data') created: {len(chunks)} total chunks indexed -> {analysis_db_dir}")
                except Exception as qa_err:
                    print(f"[Q&A Indexer] ⚠️ Background indexing error: {qa_err}")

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
                    telemetry_placeholder=tab1_telemetry_box,
                    stage_tracker=stage_tracker,
                    ollama_url=ollama_url,
                    embed_model_name=embed_model_name,
                    enable_verification=enable_verification
                )
                
                st.session_state.analysis_report = report_output
                progress_bar.progress(100)
                status_text.markdown("**:green[🎉 Forensic Analysis Complete — Master Report Available in Tab 2]**")
                
                # Instantly unload Ollama model from GPU VRAM to ensure Ollama stops background activity immediately
                from core.llm_engine import unload_ollama_vram
                unload_ollama_vram(ollama_url=ollama_url, model_name=model_name)
                unload_ollama_vram(ollama_url=ollama_url, model_name=map_model_name)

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

# --- TAB 3: INTERACTIVE EVIDENCE Q&A (CHATGPT / GEMINI STYLE CONVERSATIONAL BOT) ---
with tab3:
    col_qtitle, col_qclear = st.columns([3, 1])
    with col_qtitle:
        st.subheader("💬 Interactive Evidence Q&A ChatBot")
    with col_qclear:
        if st.button("🗑️ Clear Chat History", use_container_width=True):
            st.session_state.qa_chat_history = []
            st.rerun()

    st.caption("Conversational AI retrieval across active or historical evidence datasets.")
    
    # --- BROWSE & SELECT CHROMADB STORAGE DIRECTORY ---
    st.markdown("#### 📂 Evidence VectorStore Database Selection")
    
    col_browse, col_dir_input = st.columns([1, 3])
    with col_browse:
        if st.button("📁 Browse Past Reports", use_container_width=True):
            chosen_db = select_folder(prompt_text="Select ChromaDB Database Storage Folder")
            if chosen_db:
                st.session_state.custom_qa_db_dir = chosen_db
                st.rerun()

    past_sessions = list_past_forensic_sessions()
    session_options = {}
    
    if st.session_state.db_dir and os.path.exists(st.session_state.db_dir):
        session_options["Active Current Session"] = st.session_state.db_dir
    
    for s_name, s_path in past_sessions:
        label = f"Historical Session: {s_name}"
        if label not in session_options:
            session_options[label] = s_path

    if st.session_state.custom_qa_db_dir:
        session_options[f"Custom Browsed Folder: {st.session_state.custom_qa_db_dir}"] = st.session_state.custom_qa_db_dir

    target_db_dir = st.session_state.db_dir if st.session_state.db_dir and os.path.exists(st.session_state.db_dir) else ""

    with col_dir_input:
        if session_options:
            selected_session_label = st.selectbox(
                "Select ChromaDB Session Folder:",
                options=list(session_options.keys()),
                label_visibility="collapsed"
            )
            target_db_dir = session_options[selected_session_label]
        else:
            custom_input = st.text_input(
                "Or Paste ChromaDB Path:",
                value=st.session_state.custom_qa_db_dir,
                placeholder="/path/to/Analysis_Database/session_...",
                label_visibility="collapsed"
            )
            if custom_input and os.path.exists(custom_input):
                target_db_dir = custom_input

    st.markdown("---")

    # Display auto-saved report expander for the selected database folder if present
    session_report_file = os.path.join(target_db_dir, "Master_Forensic_Report.md") if target_db_dir else ""
    if session_report_file and os.path.exists(session_report_file):
        try:
            with open(session_report_file, "r", encoding="utf-8") as srf:
                session_report_text = srf.read()
            with st.expander("📄 View Auto-Saved Master Report for this Session", expanded=False):
                st.download_button(
                    "📥 Download Session Report (.md)", 
                    data=session_report_text, 
                    file_name=f"Session_Report_{os.path.basename(target_db_dir)}.md",
                    mime="text/markdown",
                    key=f"dl_session_rpt_{hash(target_db_dir)}"
                )
                st.markdown(session_report_text)
        except Exception:
            pass

    # Chat container: Renders all prior conversational messages chronologically
    chat_container = st.container()
    
    with chat_container:
        if not st.session_state.qa_chat_history:
            st.markdown("👋 **Ask any question about the investigated hosts, timestamps, logons, PowerShell commands, account creations, or forensic evidence.**")
        for msg in st.session_state.qa_chat_history:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])
                if msg.get("docs"):
                    with st.expander("🔍 Retrieved Evidence Chunks & Records"):
                        for d in msg["docs"]:
                            st.code(d, language="text")

    if user_prompt := st.chat_input("Ask a question about the evidence dataset..."):
        with st.spinner("🧠 Searching forensic vectorstore & SQLite evidence ledger..."):
            try:
                engine = refresh_ollama_connection(model_name, embed_model_name, ollama_url, map_model_name=map_model_name)
                if not engine.get("llm"):
                    err_msg = f"🛑 Could not connect to Ollama model `{model_name}` at `{ollama_url}`. Status: {engine.get('status')}. Ensure Ollama is running (`ollama serve`)."
                    st.session_state.qa_chat_history.append({"role": "user", "content": user_prompt})
                    st.session_state.qa_chat_history.append({"role": "assistant", "content": err_msg, "docs": []})
                    st.rerun()

                docs = []
                
                # 1. ChromaDB Vector Retrieval
                if target_db_dir and os.path.exists(target_db_dir):
                    analysis_db_dir = os.path.join(target_db_dir, "analysis_data")
                    from core.utils import safe_chroma_search
                    try:
                        if os.path.exists(analysis_db_dir) and os.path.exists(os.path.join(analysis_db_dir, "chroma.sqlite3")) and engine.get("embeddings"):
                            vstore = Chroma(
                                collection_name="analysis_data_collection",
                                persist_directory=analysis_db_dir,
                                embedding_function=engine["embeddings"]
                            )
                            docs = safe_chroma_search(vstore, user_prompt, search_type="mmr", k=12, fetch_k=40, lambda_mult=0.5)
                        elif os.path.exists(os.path.join(target_db_dir, "chroma.sqlite3")) and engine.get("embeddings"):
                            vstore = Chroma(persist_directory=target_db_dir, embedding_function=engine["embeddings"])
                            docs = safe_chroma_search(vstore, user_prompt, search_type="mmr", k=12, fetch_k=40, lambda_mult=0.5)
                        else:
                            for root, dirs, files in os.walk(target_db_dir):
                                if "chroma.sqlite3" in files and engine.get("embeddings"):
                                    try:
                                        sub_v = Chroma(persist_directory=root, embedding_function=engine["embeddings"])
                                        sub_d = safe_chroma_search(sub_v, user_prompt, search_type="mmr", k=6, fetch_k=20, lambda_mult=0.5)
                                        docs.extend(sub_d)
                                    except Exception:
                                        pass
                    except Exception as chroma_err:
                        print(f"[ChatBot Chroma Warning] Vector retrieval skipped: {chroma_err}")

                # 2. SQLite Relational Evidence Ledger Keyword Retrieval (Deterministic Fallback)
                try:
                    from core.repositories.sqlite_db import ForensicDB
                    db_candidates = [
                        os.path.join(target_db_dir, "AE_Forensic.db") if target_db_dir else None,
                        "AE_Forensic.db"
                    ]
                    for db_cand in db_candidates:
                        if db_cand and os.path.exists(db_cand):
                            f_db = ForensicDB(db_path=db_cand)
                            active_cid = getattr(st.session_state, 'active_case_id', None)
                            sql_matches = f_db.search_evidence(user_prompt, case_id=active_cid, limit=12)
                            from langchain_core.documents import Document
                            for rec in sql_matches:
                                chunk_text = f"Hostname: {rec.hostname} | User: {rec.username} | EventID: {rec.event_id} | Timestamp (UTC): {rec.timestamp_utc}\nRaw Telemetry: {rec.raw_record_json[:500]}"
                                docs.append(Document(page_content=chunk_text, metadata={"Source_CSV_File": f"SQLite_Ledger_{rec.evidence_id}"}))
                            if sql_matches:
                                break
                except Exception as sql_err:
                    print(f"[ChatBot SQLite Search Warning] {sql_err}")

                # 3. Master Forensic Report Ground Truth Context
                full_report_text = ""
                if 'analysis_report' in st.session_state and st.session_state.analysis_report and len(st.session_state.analysis_report.strip()) > 100:
                    full_report_text = st.session_state.analysis_report.strip()

                if not full_report_text and session_report_file and os.path.exists(session_report_file):
                    try:
                        with open(session_report_file, "r", encoding="utf-8") as srf:
                            full_report_text = srf.read().strip()
                    except Exception:
                        pass

                if not full_report_text:
                    reports_dir = os.path.join(os.getcwd(), "reports")
                    if os.path.exists(reports_dir):
                        rpt_files = sorted(
                            [os.path.join(reports_dir, f) for f in os.listdir(reports_dir) if f.startswith("Forensic_Report_") and f.endswith(".md")],
                            key=os.path.getmtime,
                            reverse=True
                        )
                        if rpt_files:
                            try:
                                with open(rpt_files[0], "r", encoding="utf-8") as srf:
                                    full_report_text = srf.read().strip()
                            except Exception:
                                pass

                # Build Context Payload
                retrieved_context = "\n\n".join([
                    f"--- [SOURCE: {doc.metadata.get('Source_CSV_File', 'Unknown')}] ---\n{doc.page_content}"
                    for doc in docs[:15]
                ]) if docs else "No specific raw chunk matched. Use Master Report."

                qa_prompt = f"""You are an expert Digital Forensics & Incident Response (DFIR) AI Examiner answering questions about an investigation.

=== MASTER INVESTIGATION REPORT ===
{full_report_text[:8000] if full_report_text else 'No Master Report Generated Yet.'}

=== RETRIEVED EVIDENCE TELEMETRY RECORDS ===
{retrieved_context}

=== USER QUESTION ===
{user_prompt}

INSTRUCTIONS:
1. Provide exact Hostnames, Usernames, Timestamps (UTC), Event IDs, and File Paths where applicable.
2. Ensure your answer strictly matches the facts in the Master Investigation Report and Evidence Chunks.
3. Be professional, direct, and concise. Do not invent details not present in the evidence.
4. If the answer cannot be determined from the evidence, state what evidence is present and what is missing.

FORENSIC RESPONSE:"""

                raw_answer = engine["llm"].invoke(qa_prompt)
                answer = raw_answer.content if hasattr(raw_answer, 'content') else str(raw_answer)

                if not answer or not answer.strip():
                    answer = "I queried the forensic dataset but the model returned an empty response. Please verify your query terms or check the Master Report in Tab 2."

                doc_contents = [f"[SOURCE: {d.metadata.get('Source_CSV_File', 'Unknown')}]\n{d.page_content}" for d in docs[:10]]

                st.session_state.qa_chat_history.append({"role": "user", "content": user_prompt})
                st.session_state.qa_chat_history.append({"role": "assistant", "content": answer, "docs": doc_contents})

            except Exception as qa_err:
                err_msg = f"🛑 Q&A query failed: {qa_err}"
                st.session_state.qa_chat_history.append({"role": "user", "content": user_prompt})
                st.session_state.qa_chat_history.append({"role": "assistant", "content": err_msg, "docs": []})

        st.rerun()