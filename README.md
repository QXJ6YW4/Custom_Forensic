# 🛡️ AE Forensic AI Engine — Architecture & Complete Operational Blueprint

[![Version](https://img.shields.io/badge/Version-5.1.0--Enterprise-blue.svg)](#)
[![Architecture](https://img.shields.io/badge/Architecture-LangGraph_Cyclic_Verification_Engine-green.svg)](#architecture)
[![Privacy](https://img.shields.io/badge/Privacy-100%25_Air--Gapped_Local_Execution-brightgreen.svg)](#privacy)
[![License](https://img.shields.io/badge/License-Proprietary-red.svg)](#license)

The **AE Forensic AI Engine** is an enterprise-grade, automated Digital Forensics and Incident Response (DFIR) investigation platform. Built strictly around human forensic examiner methodologies, it ingests multi-gigabyte forensic log exports (`EVTX`, `$MFT`, `LNK`, `JumpLists`, `Prefetch`, `AmCache`, `ShimCache`, `ShellBags`, `Registry`) and synthesizes them into legally defensible, minute-by-minute Master Forensic Investigation Reports in **minutes** with **zero data loss**, **zero hallucination**, and **autonomous LangGraph self-correction verification**.

---

## 📋 Executive Summary 

### The Problem Solved
In a major security incident, incident response teams collect **hundreds of thousands of log rows** across multiple hosts. A human forensic examiner requires **3 to 5 days** to manually format, filter, correlate, and analyze these exports. Traditional SIEMs create thousands of uncorrelated alerts, while basic AI prompts hallucinate timestamps or drop critical context due to token limits.

### The AE Forensic Solution
The AE Forensic AI Engine solves this by executing a **6-stage asymmetric multi-agent pipeline**:
1. **100x Speedup:** Reduces multi-day log analysis down to **minutes**.
2. **Zero Data Loss Guarantee:** Combines Rust/Polars SIMD pre-filtering with a **Zero-Match Safety Valve** and **Timeline Context Windows** ($N\pm1$ / $N\pm2$) to ensure no evidence is accidentally dropped.
3. **LangGraph Autonomous Verification & Self-Correction:** Incorporates a stateful cyclic `StateGraph` featuring an automated **Verifier Node** and **Revision Node** loop to audit host coverage, detect dropped security events, and enforce exact `.csv` evidence provenance.
4. **Strict Legally Defensible Fact Verification:** Enforces 16 Expert Witness Directives, strict tool-to-evidence mappings (`.agents/AGENTS.md`), and exact evidence `.csv` filename citations.
5. **100% Air-Gapped Local Privacy:** Runs 100% locally on your workstation/server via Ollama — zero data ever leaves your network.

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
        E1["1. IngestionTriageAgent + ThreatDetectionAgent<br/>(Evaluates 100% telemetry against 15,685+ Sigma/YARA rules & Telemetry KB)"]
        --> E2["2. The Agent Brain: 5 Specialist Sub-Agents<br/>(Parallel EVTX, MFT, LNK, Execution, Registry analysis)"]
        E2 --> E3["3. High-Density Deduplication & Case Context Extractor<br/>(Injects custom IPs/hostnames, pre-deduplication 4625 spike counting)"]
        E3 --> E4["4. LangGraph Autonomous Verification Synthesizer<br/>(StateGraph with Verifier Node & Iterative Self-Correction Loop)"]
    end

    H1 <===> E1
    H2 <===> E2
    H3 <===> E3
    H4 <===> E4
```

---

## ⚡ LangGraph Autonomous Verification & Cyclic Synthesis Engine

The Lead Synthesis Engine (`core/agents/synthesis_agent.py`) uses a stateful, cyclic **LangGraph `StateGraph`** architecture:

```mermaid
graph TD
    Start([Start Synthesis]) --> ExtractorNode[Node 1: Extractor & Dispatcher Node<br/>Indexes Hostnames & CSV Sources]
    ExtractorNode --> MapChunkNode[Node 2: Map Chunk Workers<br/>Dynamic Send API Parallel Ingestion]
    MapChunkNode --> SynthesisNode[Node 3: Synthesis Node<br/>Drafts Master Forensic Report]
    SynthesisNode --> VerifierNode[Node 4: Verifier Node<br/>Deterministic + LLM Completeness Audit]
    VerifierNode --> Decision{Verification Audit Passed?}
    Decision -- "NO (Omissions / Errors Found & Iteration < 3)" --> RevisionNode[Node 5: Revision Node<br/>Applies Audit Feedback & Injects Missing Facts]
    RevisionNode --> VerifierNode
    Decision -- "YES (Passed) OR Max Iterations Reached" --> Finalize([Finalize Report with Cryptographic SHA-256 Attestation])
```

### Key LangGraph Verification Audits:
- **Host Coverage Audit:** Deterministically verifies that every hostname in raw logs has a dedicated `### Host:` section in Section 5.
- **Critical Event Audit:** Scans Section 3 Timeline for missing security EIDs (Logons 4624/4625, Privilege Escalation 4672, Service Installs 7045, Process Creations 4688).
- **Exact Evidence CSV Provenance:** Enforces exact `.csv` filenames in markdown table columns (disallows generic "EVTX" or "MFT" labels).

---

## 🏗️ End-to-End System Architecture

```mermaid
flowchart TD
    subgraph UI ["🖥️ Stage 1: Streamlit UI & Pre-Flight (app.py)"]
        A["User Inputs Files & Case Notes"] --> B["Refresh Ollama Dual-Model Engine<br/>(map_llm: qwen2.5-coder:7b | llm: qwen3.5:9b-mlx / qwen2.5:7b)"]
        B --> C["Delta Sync Threat Intelligence<br/>(Sigma HQ + YARA repos)"]
        C --> D["Compile Master Threat Intelligence Regex<br/>(Knowledge.yaml + 2,066 YARA strings + 161 Sigma EIDs)"]
    end

    subgraph INGEST ["⚡ Stage 2: Ingestion & Vectorized Pre-Filter (core/ingestion.py & pre_filter.py)"]
        D --> E["Multi-Threaded Polars CSV Parser<br/>(Auto-detects delimiters & UTF-8/16/Latin-1 encodings)"]
        E --> F["Header Normalization & Smart Timestamp Selection<br/>(38 candidate timestamps, synthetic 'N/A' fallback)"]
        F --> G["Rust/Polars SIMD Pre-Filter Engine<br/>(Drops noise, preserves hits + N±1 / N±2 timeline context)"]
        G --> H["IngestionTriageAgent<br/>(Routes evidence into 5 Domain Buckets: EVTX, MFT, LNK, Execution, Registry)"]
    end

    subgraph DETECTION ["🎯 Stage 3: Dual Threat Detection & RAG Retrieval (core/agents & rule_indexer.py)"]
        H --> I["Threat Detection Agent<br/>(Parallel SIMD/Regex scan of 15,685+ Sigma & YARA rules + 5 DNS Tunnel Methods)"]
        H --> J["ChromaDB Vector Store RAG Search<br/>(Semantic similarity match of evidence sample against embedded rules)"]
        I & J --> K["Combined Threat Intelligence Context"]
    end

    subgraph AGENTS ["🧠 Stage 4: Parallel Specialist Sub-Agents (core/llm_engine.py & core/agents/)"]
        K --> L["Concurrent Execution Pool (ThreadPoolExecutor max_workers=2)"]
        L --> M1["🛡️ EVTX Security Agent (Auth, Logons 4624/4625, Services 7045)"]
        L --> M2["📁 MFT FileSystem Agent (Timestomping, ADS, uSecZeros)"]
        L --> M3["🔗 LNK & JumpLists Agent (Target Paths, Network Shares, Serials)"]
        L --> M4["⚡ Execution Agent (Prefetch, ShimCache, AmCache SHA1s)"]
        L --> M5["🔑 Registry & ShellBags Agent (Run keys, UserAssist, Folder Trails)"]
        M1 & M2 & M3 & M4 & M5 --> N["_run_sub_agent_safe (Deduplication & 35,000 char high-density batching)"]
    end

    subgraph SYNTHESIS ["📋 Stage 5: LangGraph Synthesis & Verification (synthesis_agent.py)"]
        N --> O["flush_all_ollama_vram()<br/>(Purges active models from VRAM to keep RAM green)"]
        O --> P["LangGraph Stateful Synthesis Graph<br/>(Extractor ➔ Map Fan-out ➔ Synthesis ➔ Verifier Node)"]
        P --> Q{"Passed Verifier Audit?"}
        Q -- "No" --> R["Revision Node (Injects missing hosts/events)"] --> P
        Q -- "Yes" --> S["Master Forensic Report (SHA-256 Chain of Custody Attestation)"]
    end

    subgraph POST ["🔌 Stage 6: Post-Processing & Background Tasks"]
        S --> T["Instant GPU VRAM Release (unload_ollama_vram keep_alive: 0)"]
        S --> U["Auto-Archive Report to /reports & DB Storage"]
        S --> V["Async Background Thread: Index Vectorstore for Tab 3 Chatbot"]
    end
```

---

## 🔍 Exhaustive File & Component Breakdown

Every file in the codebase has a distinct, decoupled responsibility:

### 1. User Interface & Orchestration Layer
* **[`app.py`]:** The primary Streamlit entry point. Manages session state, tab rendering (Tab 1: Incident Analysis, Tab 2: Master Report, Tab 3: Interactive Q&A Chatbot, Tab 4: Live Telemetry), file selection queues, model modal dialogs, and LangGraph verification controls.

### 2. Ingestion & Pre-Filtering Engine
* **[`core/ingestion.py`]:** High-speed multi-threaded evidence parser.
  * **Auto-Encoding & Delimiter Detection:** Resolves UTF-8, UTF-16, Latin-1, comma, tab (`\t`), and semicolon delimiters.
  * **Header Normalization:** Maps header variations (e.g. `Link Date` $\rightarrow$ `LinkDate`) using `COLUMN_ALIASES`.
  * **Smart Timestamp Resolution:** Evaluates 38 candidate timestamp columns to select a valid, non-null timestamp. Assigns synthetic `"N/A"` timestamps to static config files (e.g. `FirewallRules.csv`) so no files are rejected.
  * **Zero-Row Skipping:** Gracefully skips 0-row empty exports without failing the pipeline.
* **[`core/pre_filter.py`]:** Vectorized pre-filter regex engine.
  * **Master Regex Compilation (`build_threat_patterns`):** Combines `Knowledge.yaml` terms, **2,066 YARA string patterns**, and **161 Sigma Event IDs**.
  * **Timeline Context Windows:** Preserves $N-1..N+1$ (EVTX) or $N-2..N+2$ (non-EVTX) rows around matches.
  * **Zero-Match Safety Valve:** If a file yields 0 matches, 100% of rows are retained.

### 3. Threat Intelligence & Vector Store Layer
* **[`core/rule_indexer.py`]:** Delta-sync manager for threat intelligence.
  * Clones/pulls Sigma HQ (`.yml`) and YARA (`.yar`) repositories, calculates SHA-256 delta hashes, and builds the ChromaDB vector store (`chromadb_rules_storage`).
  * **`extract_yara_strings`:** Extracts 2,066 actionable string literals from YARA rules.
  * **`extract_sigma_event_ids`:** Extracts 119 Event IDs from Sigma detection blocks.
* **[`core/telemetry_kb.py`]:** Canonical log catalog defining column signatures for EVTX, MFT, LNK, JumpLists, Prefetch, AmCache, ShimCache, Registry, and ShellBags.

### 4. Pipeline Execution & Model Management
* **[`core/llm_engine.py`]:** Pipeline orchestration brain.
  * **`refresh_ollama_connection`:** Connects dual models (`map_llm` for extraction, `llm` for synthesis).
  * **`analyze_logs`:** Coordinates Stages 3 through 5, performs ChromaDB RAG similarity queries (`sigma_db.similarity_search`), and manages parallel execution pools.
  * **`flush_all_ollama_vram`:** Queries Ollama REST API (`/api/ps`) and forces unmount of all loaded models prior to Stage 5 to prevent high memory pressure.
  * **`unload_ollama_vram`:** Posts `keep_alive: 0` to Ollama post-synthesis to release VRAM instantly.

### 5. Multi-Agent System & LangGraph Engine (`core/agents/`)
* **[`ingestion_triage_agent.py`]:** Routes evidence into 5 domain buckets based on column signatures.
* **[`threat_detection_agent.py`]:** Deterministic parallel rule scanner.
  * Scans **15,685+ Sigma and YARA rules** against 100% of telemetry batches.
  * **5-Method DNS Tunneling Engine:** Features a mathematical **Shannon Entropy Calculator** ($H(X) > 4.2$) and heuristic scanners for DNS process correlation, subdomain length, query velocity, and record type abuse.
* **[`evtx_agent.py`]:** EVTX Security Specialist Agent (Auth, Logons 4624/4625, 4672, Services 7045, DNS 22).
* **[`mft_agent.py`]:** MFT FileSystem Specialist Agent (Timestomping SI 0x10 vs FN 0x30, ADS Zone.Identifier).
* **[`lnk_agent.py`]:** LNK & JumpLists Specialist Agent (Local/Network Target Paths, Machine IDs, Volume Serials).
* **[`execution_agent.py`]:** Execution Specialist Agent (Prefetch run counts, ShimCache, AmCache SHA1 hashes).
* **[`registry_agent.py`]:** Registry & ShellBags Specialist Agent (Run keys, UserAssist, Folder Navigation Trails).
* **[`synthesis_agent.py`]:** LangGraph Lead Investigator Synthesis Agent (`StateGraph`). Features dynamic `Send()` parallel map fan-out, automated deterministic & LLM `verifier_node`, and `revision_node` self-correction loop.

---

## 💻 Recommended Hardware & Model Presets

### Selected Setup for 24GB Unified Memory Macs (Recommended)
```bash
# Pull the recommended model suite
ollama pull qwen3.5:9b-mlx
ollama pull qwen2.5-coder:7b
ollama pull nomic-embed-text
```

| Setting in Sidebar | Model Name | Role Purpose | VRAM Footprint |
|---|---|---|---|
| **Sub-Agent Model (`map_llm`)** | `qwen2.5-coder:7b` | Rapid domain evidence extraction | ~4.2 GB |
| **Lead Synthesis Model (`llm`)** | `qwen3.5:9b-mlx` or `qwen2.5:7b` | Master Report Synthesis & LangGraph Verification | ~4.2 - 5.2 GB |
| **Embedding Model (`embeddings`)** | `nomic-embed-text` | Vectorizing Sigma/YARA rules & evidence chunks for Chatbot | ~0.3 GB |

---

## 🚀 Installation & Quick Start

```bash
# 1. Install production dependencies (includes LangGraph v0.2+)
pip install -r requirements.txt

# 2. Pull optimal models via Ollama
ollama pull qwen3.5:9b-mlx && ollama pull qwen2.5-coder:7b && ollama pull nomic-embed-text

# 3. Launch application
./Run_AI.sh
```

---

## 📄 License & Proprietary Notice

Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.  
Proprietary and confidential. Unauthorized copying, distribution, or modification is strictly prohibited.
