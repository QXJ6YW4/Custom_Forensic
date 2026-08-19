# 🛡️ AE Forensic AI Engine — Architecture & Complete Operational Blueprint

[![Version](https://img.shields.io/badge/Version-6.0.0--Enterprise-blue.svg)](#)
[![Architecture](https://img.shields.io/badge/Architecture-Direct--Feed_LangGraph_Verification_Engine-green.svg)](#architecture)
[![Performance](https://img.shields.io/badge/Performance-20x--35x_Accelerated_Synthesis-orange.svg)](#performance)
[![Privacy](https://img.shields.io/badge/Privacy-100%25_Air--Gapped_Local_Execution-brightgreen.svg)](#privacy)
[![License](https://img.shields.io/badge/License-Proprietary-red.svg)](#license)

The **AE Forensic AI Engine** is an enterprise-grade, automated Digital Forensics and Incident Response (DFIR) investigation platform. Built strictly around human forensic examiner methodologies, it ingests multi-gigabyte forensic log exports (`EVTX`, `$MFT`, `LNK`, `JumpLists`, `Prefetch`, `AmCache`, `ShimCache`, `ShellBags`, `Registry`) and synthesizes them into legally defensible, minute-by-minute Master Forensic Investigation Reports in **8 to 15 minutes** with **zero data loss**, **zero hallucination**, an **immutable SQLite chain of custody ledger**, and **deterministic LangGraph Format Guard verification**.

---

## 📋 Executive Summary 

### The Problem Solved
In a major security incident, incident response teams collect **hundreds of thousands of log rows** across multiple hosts. A human forensic examiner requires **3 to 5 days** to manually format, filter, correlate, and analyze these exports. Traditional SIEMs create thousands of uncorrelated alerts, while basic AI prompts hallucinate timestamps or drop critical context due to token limits.

### The AE Forensic Solution
The AE Forensic AI Engine executes a **high-speed, 6-stage asymmetric multi-agent pipeline**:
1. **Accelerated Execution (8–15 Minutes):** Reduces multi-day log analysis down to minutes via **Direct-Feed Synthesis** and warm GPU VRAM retention.
2. **Immutable Forensic Evidence Ledger:** SQLite database with database-level immutability triggers (`BEFORE UPDATE/DELETE ABORT`), WAL mode, and compound indexes (`idx_evidence_case_host`, `idx_evidence_timestamp`, `idx_evidence_case_eid`) preserving the legal chain of custody.
3. **Zero Data Loss Guarantee:** Combines Rust/Polars SIMD pre-filtering with a **Zero-Match Safety Valve** and **Timeline Context Windows** ($N\pm1$ / $N\pm2$) to ensure no evidence is accidentally dropped.
4. **LangGraph Direct-Feed Verification Synthesizer:** Incorporates a stateful `StateGraph` with a **Deterministic Python Format Guard** and **Verification Node** to audit host coverage, detect dropped security events, and enforce exact `.csv` evidence provenance.
5. **Strict Legally Defensible Fact Verification:** Enforces 16 Expert Witness Directives, strict tool-to-evidence mappings (`.agents/AGENTS.md`), exact evidence `.csv` filename citations, and generates cryptographic SHA-256 attestation artifacts (`Master_Forensic_Report_Verification.md`).
6. **100% Air-Gapped Local Privacy:** Runs 100% locally on your workstation/server via Ollama — zero data ever leaves your network.

---

## 🏛️ Human Forensic Examiner Methodology Alignment

The AI engine mirrors the exact 4-tier decision process of a Senior DFIR Examiner:

```mermaid
flowchart TD
    subgraph EXAMINER ["👨‍💻 Human Examiner Methodology"]
        H1["1. Review Evidence with Threat Intelligence & Knowledge"] 
        --> H2["2. Perform Domain-Isolated Behavioral Extractions"]
        H2 --> H3["3. Filter Noise & Aggregate Security Spikes"]
        H3 --> H4["4. Reconstruct Timeline & Synthesize Master Report"]
    end

    subgraph ENGINE ["🤖 AE Forensic AI Engine Implementation"]
        E1["1. IngestionTriageAgent + ThreatDetectionAgent<br/>(Evaluates 100% telemetry against 15,995+ Sigma/YARA rules & Telemetry KB)"]
        --> E2["2. The Agent Brain: 5 Modular Specialist Sub-Agents<br/>(Parallel EVTX, MFT, LNK, Execution, Registry analysis in core/agents/)"]
        E2 --> E3["3. High-Density Deduplication & Case Context Extractor<br/>(Immutable SQLite Ledger indexing, brute-force spike counting)"]
        E3 --> E4["4. LangGraph Direct-Feed Verification Synthesizer<br/>(Modular 3-Pass Synthesis + Deterministic Format Guard)"]
    end

    H1 <===> E1
    H2 <===> E2
    H3 <===> E3
    H4 <===> E4
```

---

## ⚡ Direct-Feed LangGraph Synthesis & Verification Architecture

The Lead Synthesis Engine ([`core/agents/synthesis_agent.py`](file:///Users/aelchi91/Documents/AI_Activity/Custom_Forensic/core/agents/synthesis_agent.py)) uses a streamlined **Direct-Feed LangGraph `StateGraph`** architecture:

```mermaid
graph TD
    Start([Start Synthesis]) --> ExtractorNode[Node 1: Extractor & Dispatcher Node<br/>Indexes Hostnames, CSV Sources & Ledger IDs]
    ExtractorNode --> IngestionNode[Node 2: Direct-Feed Ingestion Node<br/>Directly Combines Specialist Agent Findings]
    IngestionNode --> SynthesisNode[Node 3: Modular 3-Pass Synthesizer<br/>Pass 1: Summary & 8-Col Table (2K tokens)<br/>Pass 2: Chronological Timeline (4K tokens)<br/>Pass 3: IOCs & Host-by-Host 5.1-5.6 (4K tokens)]
    SynthesisNode --> FormatGuard[Deterministic Python Format Guard<br/>• Enforces 6/6 Mandatory Sections<br/>• Fixes 8-Col / 5-Col Table Schemas<br/>• Injects Missing Host Subsections 5.1-5.6<br/>• Strips Raw EVID Tags]
    FormatGuard --> VerifierNode[Node 4: Verifier Node<br/>Audits Completeness & Generates Verification Report]
    VerifierNode --> Decision{Verification Audit Passed?}
    Decision -- "Structural Defect (< 1 Iteration)" --> RevisionNode[Node 5: Targeted Revision Node<br/>Patches Specific Section Zone]
    RevisionNode --> VerifierNode
    Decision -- "Passed (Standard)" --> Finalize([Finalize Master Report + Master_Forensic_Report_Verification.md<br/>Cryptographic SHA-256 Attestation])
```

### Key LangGraph Verification & Format Guard Audits:
- **Mandatory 6-Section Order:** Deterministically enforces exact `1. Executive Summary ➔ 2. Critical Findings ➔ 3. Comprehensive Incident Timeline ➔ 4. IOCs ➔ 5. Host-by-Host Technical Analysis ➔ 6. Strategic Recommendations`.
- **Host-by-Host Multi-Host Isolation:** Ensures every host identified in telemetry has a dedicated `### Host: [Hostname]` block with all 6 sub-sections (5.1–5.6).
- **Mandatory Table Schema Enforcement:** Validates that Section 2 is an 8-column table and Section 3 is a 5-column chronological timeline table.
- **Evidence Provenance Audit:** Enforces exact evidence `.csv` filenames in citations while stripping internal ledger tags (`EVID-xxx`) for court-admissible presentation.
- **Verification Audit Artifact:** Automatically outputs `Master_Forensic_Report_Verification.md` documenting evidence coverage and omitted records.

---

## 🏗️ End-to-End System Pipeline

```mermaid
flowchart TD
    subgraph UI ["🖥️ Stage 1: Streamlit UI & Pre-Flight (app.py)"]
        A["User Selects Files & Case Notes"] --> B["Refresh Ollama Dual-Model Engine<br/>(map_llm: 2,048 tokens | llm: 4,096 tokens, num_ctx: 32,768)"]
        B --> C["Delta Sync Threat Intelligence<br/>(Sigma HQ + YARA repos)"]
        C --> D["Compile Master Threat Intelligence Regex<br/>(Knowledge.yaml + YARA strings + Sigma EIDs)"]
    end

    subgraph INGEST ["⚡ Stage 2: Ingestion & Immutable Ledger (core/ingestion.py & repositories/sqlite_db.py)"]
        D --> E["Multi-Threaded Polars CSV Parser<br/>(Auto-detects delimiters & UTF-8/16/Latin-1 encodings)"]
        E --> F["Header Normalization & Smart Timestamp Selection<br/>(38 candidate timestamps, synthetic 'N/A' fallback)"]
        F --> G["Rust/Polars SIMD Pre-Filter Engine<br/>(Drops noise, preserves hits + N±1 / N±2 timeline context)"]
        G --> H["Ingestion to Immutable SQLite Ledger<br/>(WAL Mode, Compound Indexes, Immutability Triggers)"]
        H --> I["IngestionTriageAgent<br/>(Routes evidence into 5 Domain Buckets: EVTX, MFT, LNK, Execution, Registry)"]
    end

    subgraph DETECTION ["🎯 Stage 3: Threat Detection (core/agents/threat_detection_agent.py)"]
        I --> J["Threat Detection Agent<br/>(SIMD/Regex scan of 15,995+ Sigma & YARA rules + 5 DNS Tunnel Methods)"]
    end

    subgraph AGENTS ["🧠 Stage 4: Domain Specialist Sub-Agents (core/agents/)"]
        J --> K["Warm VRAM Execution Pool (ThreadPoolExecutor max_workers=1)"]
        K --> M1["🛡️ EVTX Security Agent (Auth, Logons 4624/4625, Services 7045)"]
        K --> M2["📁 MFT FileSystem Agent (Timestomping SI 0x10 vs FN 0x30, ADS)"]
        K --> M3["🔗 LNK & JumpLists Agent (Target Paths, Network Shares, Volume Serials)"]
        K --> M4["⚡ Execution Agent (Prefetch run counts, ShimCache, AmCache SHA1s)"]
        K --> M5["🔑 Registry & ShellBags Agent (Run keys, UserAssist, Folder Trails)"]
        M1 & M2 & M3 & M4 & M5 --> N["_run_sub_agent_safe (Deduplication & High-Density Chunking)"]
    end

    subgraph SYNTHESIS ["📋 Stage 5: LangGraph Direct-Feed Synthesis (core/agents/synthesis_agent.py)"]
        N --> O["flush_all_ollama_vram()<br/>(Transitions GPU VRAM to Lead Synthesis Model)"]
        O --> P["LangGraph Direct-Feed Synthesis Graph<br/>(Extractor ➔ Ingestion ➔ 3-Pass Synthesis ➔ Format Guard ➔ Verifier Node)"]
        P --> Q["Master Forensic Report + Verification Audit (SHA-256 Chain of Custody)"]
    end

    subgraph POST ["🔌 Stage 6: Post-Processing & Non-Competing Background Tasks"]
        Q --> R["Instant GPU VRAM Release (unload_ollama_vram keep_alive: 0)"]
        Q --> S["Auto-Archive Report to case folder & DB Storage"]
        Q --> T["Deferred Background Thread: Index Vectorstore for Tab 3 Chatbot (Zero GPU Contention)"]
    end
```

---

## 🔍 Modular Component Breakdown

```
AE_Forensic_AI/
├── app.py                          # Streamlit UI, session manager & pipeline orchestration
├── core/
│   ├── ingestion.py                # Multi-threaded Polars CSV parser & column normalizer
│   ├── pre_filter.py               # Vectorized regex pre-filtering & timeline context windows
│   ├── llm_engine.py               # Model management, Ollama connections & specialist orchestration
│   ├── rule_indexer.py             # Threat intelligence delta-sync (Sigma HQ + YARA repos)
│   ├── telemetry_kb.py             # Canonical log catalog & column signatures
│   ├── utils.py                    # Hardware detection & persistent pooled HTTP session (get_http_session)
│   ├── domain/
│   │   └── models.py               # Immutable domain models (Case, SourceFile, EvidenceRecord)
│   ├── repositories/
│   │   └── sqlite_db.py            # High-performance SQLite ledger (WAL mode, compound indexes)
│   ├── services/
│   │   └── case_service.py         # Case management & ledger ingestion service
│   └── agents/                     # Modular DFIR Specialist Sub-Agents
│       ├── __init__.py
│       ├── ingestion_triage_agent.py
│       ├── threat_detection_agent.py # 15,995+ Sigma & YARA rule evaluator + DNS entropy scanner
│       ├── evtx_agent.py           # Windows Event Logs specialist
│       ├── execution_agent.py      # Prefetch, ShimCache, AmCache specialist
│       ├── mft_agent.py            # $MFT filesystem & timestomping specialist
│       ├── lnk_agent.py            # LNK link files & JumpLists specialist
│       ├── registry_agent.py       # Registry hives & ShellBags specialist
│       └── synthesis_agent.py      # LangGraph Direct-Feed Synthesis & Format Guard Engine
└── tests/
    ├── __init__.py
    └── test_report_and_chatbot.py  # Unit test suite verifying format enforcement & speed
```

---

## 💻 Recommended Hardware & Model Presets

### Selected Setup for Apple Silicon (24GB+ Unified Memory) or NVIDIA GPUs
```bash
# Pull the recommended model suite
ollama pull qwen2.5:14b
ollama pull qwen2.5-coder:7b
ollama pull nomic-embed-text
```

| Model Configuration | Model Name | Role Purpose | Context / Token Budget |
|---|---|---|---|
| **Sub-Agent Model (`map_llm`)** | `qwen2.5-coder:7b` | Rapid domain evidence extraction | `num_ctx: 16384` \| `num_predict: 2048` |
| **Lead Synthesis Model (`llm`)** | `qwen2.5:14b` | Master Report Synthesis & Verification | `num_ctx: 32768` \| `num_predict: 4096` |
| **Embedding Model (`embeddings`)** | `nomic-embed-text` | Vectorizing rules & evidence chunks for Chatbot | Post-synthesis deferred indexing |

---

## 🚀 Installation & Quick Start

```bash
# 1. Clone repository
git clone https://github.com/YourOrg/AE_Forensic_AI.git
cd AE_Forensic_AI

# 2. Install production dependencies
pip install -r requirements.txt

# 3. Pull required Ollama models
ollama pull qwen2.5:14b && ollama pull qwen2.5-coder:7b && ollama pull nomic-embed-text

# 4. Run automated test suite
python3 -m unittest discover -s tests -v

# 5. Launch application
streamlit run app.py
```

---

## 📄 License & Proprietary Notice

Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.  
Proprietary and confidential. Unauthorized copying, distribution, or modification is strictly prohibited.
