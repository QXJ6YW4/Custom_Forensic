# 🛡️ AE Forensic AI Engine — Multi-Agent Digital Forensics & Incident Response Platform

[![Version](https://img.shields.io/badge/Version-6.0.0--Enterprise-blue.svg)](#)
[![Architecture](https://img.shields.io/badge/Architecture-LangGraph_Multi--Agent_Direct--Feed-green.svg)](#)
[![Privacy](https://img.shields.io/badge/Privacy-100%25_Local_Air--Gapped-brightgreen.svg)](#)
[![Integrity](https://img.shields.io/badge/Integrity-SHA--256_Cryptographic_Sealing-orange.svg)](#)
[![Test Suite](https://img.shields.io/badge/Tests-23%2F23_Passing_(100%25)-success.svg)](#)

> **"A fully air-gapped, multi-agent AI digital forensics platform that analyzes millions of Windows triage logs, reconstructs multi-day attack timelines, isolates per-host evidence, and generates court-admissible forensic reports in minutes — powered 100% locally by Ollama."**

---

## 📖 Table of Contents
1. [Executive Overview](#-executive-overview)
2. [Platform Architecture & Specialist Detective Squad](#-platform-architecture--specialist-detective-squad)
3. [The 6-Stage End-to-End Processing Pipeline](#-the-6-stage-end-to-end-processing-pipeline)
4. [LangGraph 3-Pass Synthesis Engine (5Ws & 1H Framework)](#-langgraph-3-pass-synthesis-engine-5ws--1h-framework)
5. [Master Artifact Tool Reference & Ground Rules](#-master-artifact-tool-reference--ground-rules)
6. [Interactive Forensic Q&A Assistant (Agent-Grade Hybrid RAG)](#-interactive-forensic-qa-assistant-agent-grade-hybrid-rag)
7. [Immutable Evidence Lockbox (SQLite Ledger)](#-immutable-evidence-lockbox-sqlite-ledger)
8. [Recommended AI Models & Local Hardware Setup](#-recommended-ai-models--local-hardware-setup)
9. [Quick Start & Launch Guide (`Run_AI.sh`)](#-quick-start--launch-guide-run_aish)
10. [Automated Verification & Integrity Testing](#-automated-verification--integrity-testing)

---

## 🌟 Executive Overview

During major cybersecurity incidents (such as ransomware outbreaks, advanced persistent threat intrusions, and insider data theft), incident response teams collect tens of gigabytes of raw Windows artifact exports.

* **The Challenge:** A senior forensic examiner typically spends **3 to 5 business days** manually parsing CSV outputs, correlating disparate event IDs across multiple machines, verifying timestamps, and assembling an executive narrative.
* **The Solution:** The **AE Forensic AI Engine** automates this end-to-end workflow in **8 to 15 minutes** while upholding courtroom standards of evidence:
  - 🖥️ **Host Attribution:** Identifies every compromised Domain Controller, member server, and workstation.
  - 👤 **Account Mapping:** Differentiates between targeted victim accounts and attacker-created persistence accounts.
  - ⏱️ **Multi-Day Timeline:** Reconstructs minute-by-minute activity spanning all incident dates and exports a companion CSV.
  - 📄 **File Access Trails:** Pinpoints exact document paths and network shares traversed by the adversary.
  - ⚡ **Execution & Persistence:** Correlates Prefetch executions, service installations, and anti-forensic log clearing.
  - 🛡️ **Air-Gapped Privacy:** Operates 100% offline via local LLMs. Zero telemetry or confidential case data leaves your workstation.

---

## 🕵️‍♂️ Platform Architecture & Specialist Detective Squad

The platform avoids monolithic prompt failures by decomposing forensic analysis across **specialist domain agents**, structured storage, and an adversarial verification loop:

```mermaid
flowchart TD
    RawData["📁 Raw Evidence Artifacts (CSV / Windows Triage Exports)"] --> Ingestion["🚦 Ingestion Triage Agent (core/ingestion.py)"]
    
    Ingestion --> PreFilter["⚡ Smart Pre-Filter & Anomaly Spike Detector (core/pre_filter.py)"]
    PreFilter --> DB[("🔒 Immutable SQLite Evidence Ledger (AE_Forensic.db)")]
    
    DB --> ThreatAgent["🎯 Threat Detection Agent (15,995+ Sigma & YARA Rules)"]
    DB --> EVTX["🛡️ EVTX Specialist (Logons, Privileges, Account Creation)"]
    DB --> MFT["📁 MFT Specialist (FileSystem Timestamps & MACB Allocations)"]
    DB --> LNK["🔗 LNK & JumpLists Specialist (User File Access & Network Shares)"]
    DB --> EXEC["⚡ Program Execution Specialist (Prefetch, AmCache, ShimCache)"]
    DB --> REG["🔑 Registry & ShellBags Specialist (RunKeys, UserAssist, Explorer Trails)"]
    
    EVTX --> LangGraph["📝 LangGraph 3-Pass Synthesis Engine (core/agents/synthesis_agent.py)"]
    MFT --> LangGraph
    LNK --> LangGraph
    EXEC --> LangGraph
    REG --> LangGraph
    ThreatAgent --> LangGraph
    
    LangGraph --> Verifier{"🔍 Dual-Model Adversarial Verifier Node"}
    Verifier -- "0 Defects" --> Report["📋 Certified Master Forensic Report & CSV Timeline"]
    Verifier -- "Issues Detected" --> Revision["🔄 Revision & Auto-Scrubbing Node"]
    Revision --> Verifier
    
    DB --> QAService["🤖 Forensic Q&A Assistant (Hybrid RAG Engine)"]
```

### Specialist Agent Capabilities:

| Agent | Artifact Domain | Key Forensic Capabilities |
| :--- | :--- | :--- |
| **Ingestion Triage Agent** | All Ingested CSVs | Multi-threaded CSV ingestion, timestamp normalization, and evidence routing. |
| **Threat Detection Agent** | Threat Signatures | Evaluates telemetry against 15,995+ Sigma rules, IOC lists, and attack patterns. |
| **EVTX Security Agent** | Windows Event Logs | Decodes logon bursts (`EID 4625`), admin elevation (`EID 4672`), account creations (`EID 4720`), group additions (`EID 4732`), service installs (`EID 7045`), and log clearing (`EID 1102`). |
| **MFT FileSystem Agent** | Master File Table ($MFT) | Validates record allocations, identifies timestomping, and detects rapid file creation/wiping. |
| **LNK & JumpLists Agent** | Shortcut & JumpList Files | Reconstructs user document opening history, network share traversal (`\\path\share`), and MRU lists. |
| **Program Execution Agent** | Prefetch / ShimCache / BAM | Documents execution counts, run timestamps, and binary locations (`PECmd`). |
| **Registry & ShellBags Agent** | Registry Hives | Maps UserAssist executions, ShellBags folder navigation, and persistence Run keys. |

---

## 🧠 The 6-Stage End-to-End Processing Pipeline

1. **Stage 1: Multi-Threaded Ingestion (`core/ingestion.py`)**  
   Ingests multi-gigabyte forensic triage CSVs in parallel with strict schema detection and header sanitization.
2. **Stage 2: Context-Preserving Pre-Filtering (`core/pre_filter.py`)**  
   Suppresses millions of lines of benign background noise while preserving 100% of anomalous security spikes and their temporal context windows.
3. **Stage 3: Immutable Ledger Storing (`core/repositories/sqlite_db.py`)**  
   Persists every forensic event into an ACID-compliant, write-ahead logging (WAL) SQLite database with database-level immutability triggers.
4. **Stage 4: Parallel Specialist Investigation (`core/agents/`)**  
   Domain agents perform deterministic extraction and forensic reasoning in parallel.
5. **Stage 5: LangGraph 3-Pass Master Report Synthesis (`core/agents/synthesis_agent.py`)**  
   Synthesizes the 7-section Master Report and exports a court-ready chronological CSV timeline.
6. **Stage 6: Interactive Forensic RAG Service (`core/services/qa_service.py`)**  
   Initializes the hybrid vector + SQL knowledge retrieval engine for analyst Q&A.

---

## 📝 LangGraph 3-Pass Synthesis Engine (5Ws & 1H Framework)

To guarantee that complex reports never exceed LLM output token limits or drop critical evidence, report generation is divided into **three discrete synthesis passes**:

```mermaid
graph TD
    subgraph Pass 1: Executive Overview & Findings
        P1A["Section 1: Executive Summary (5Ws & 1H Profile)"]
        P1B["Section 2: 8-Column Critical Findings Table (MITRE ATT&CK)"]
    end
    
    subgraph Pass 2: Multi-Day Timeline Reconstruction
        P2A["Section 3: 5-Column Chronological Timeline Table"]
        P2B["Export: Forensic_Timeline_<CaseID>.csv Companion Dataset"]
    end
    
    subgraph Pass 3: Host Attribution, Remediation & Attack Reconstruction
        P3A["Section 4: Actionable Indicators of Compromise (IOCs)"]
        P3B["Section 5: Host-by-Host Technical Deep-Dive (5.1–5.6 per host)"]
        P3C["Section 6: Strategic Recommendations & Evidence Gaps"]
        P3D["Section 7: Investigative Conclusion & Attack Reconstruction"]
    end
```

### Master Report Structure (7 Authoritative Sections):
* **Section 1: Executive Summary:** High-level narrative with structured 5Ws & 1H incident profile.
* **Section 2: Critical Findings Table:** 8-column tabular summary mapped to MITRE ATT&CK techniques.
* **Section 3: Comprehensive Incident Timeline:** 5-column chronological event ledger spanning the full dwell time, corroborated by companion CSV export.
* **Section 4: Indicators of Compromise (IOCs):** Actionable IPs, accounts, files, and persistence keys.
* **Section 5: Host-by-Host Technical Analysis:** Per-host forensic dissection (5.1 Logons, 5.2 Network, 5.3 Execution, 5.4 Advanced Threat Activity, 5.5 Alternate Explanations, 5.6 Files Accessed).
* **Section 6: Strategic Recommendations & Evidence Gaps:** Immediate credential revocation, memory acquisition, and directory hardening.
* **Section 7: Investigative Conclusion & Attack Reconstruction:** Descriptive synthesis detailing **What Happened** (incident overview, scope, and impact) and **How It Happened** across five distinct operational phases (Password Spraying, Privilege Escalation, Document Reconnaissance, Process Execution, and Anti-Forensic Tampering).

### The 5Ws & 1H Investigative Framework:
* 👤 **WHO:** Verified target systems, attacker-controlled accounts, and impacted human user accounts.
* ⚡ **WHAT:** Scope of unauthorized activities (password spraying, privilege escalation, file staging).
* ⏱️ **WHEN:** Confirmed incident timeframe, initial access timestamp, dwell time, and breakout time.
* 🏢 **WHERE:** Impacted network infrastructure (Domain Controllers, Member Servers, Workstations) and network shares.
* 🎯 **WHY:** Adversary intent and objectives (credential harvesting, persistence, lateral traversal, exfiltration).
* 🛠️ **HOW:** Attack vectors, scheduled services, PsExec, and LOLBAS utilities leveraged.

### Host-by-Host Deep-Dive (Pass 3 Subsections):
* **5.1 Logons & Authentication:** Successful logons, privilege assignments, failed logon bursts (*Cites `EvtxECmd` only*).
* **5.2 Network & IP Communications:** RDP sessions, UNC network file share connections, and external endpoints.
* **5.3 Process Execution & Persistence:** Executed binaries (*Cites `PECmd`/Prefetch*) and service installations (`EID 7045`).
* **5.4 Advanced Threat Activity:** Log wiping (`EID 1102`), WMI event consumers, and remote execution tools.
* **5.5 Alternate Explanations (Defense Perspective):** Evaluates whether actions could be legitimate system administration vs adversary activity.
* **5.6 Files & Folders Accessed:** Explicitly lists every opened file and folder trail (*Cites `LECmd` / JumpLists only*).

---

## 📜 Master Artifact Tool Reference & Ground Rules

The AI engine enforces strict evidentiary mapping rules to prevent cross-tool contamination:

| Artifact / Tool Citation | Legitimate Forensic Evidence Domain | Forbidden Citations |
| :--- | :--- | :--- |
| **`EvtxECmd` / `.evtx`** | **Windows Event Logs ONLY** (Logons 4624/4625, Services 7045, Process 4688, Logs Cleared 1102, Admin Privileges 4672, Account Creation 4720/4732). | Cannot be cited for file access trails in Section 5.6. |
| **`MFTECmd` / `$MFT`** | **MFT File System Records ONLY** (File allocations, MACB timestamps, directory creations/deletions). | Cannot be cited for logon authentication. |
| **`LECmd` / `JumpLists`** | **Link Files & JumpLists ONLY** (User document interaction, target paths, volume serial numbers). | Cannot be cited for Windows Event Logins. |
| **`PECmd` / `Prefetch`** | **Program Execution Activity ONLY** (Execution counts, run timestamps, executable paths). | Cannot be cited for logon authentication. |
| **`RECmd` / `ShellBags`** | **Registry Hives & ShellBags ONLY** (Run keys, UserAssist, Explorer folder navigation). | Cannot be cited for Event Logins. |

---

## 🤖 Interactive Forensic Q&A Assistant (Agent-Grade Hybrid RAG)

Investigators can ask open-ended or technical questions directly against the case data:

```text
👤 Investigator: "What are the verified compromised hostnames and users in this incident?"

🤖 Detective Assistant:
🖥️ Verified Compromised Systems & Hostnames:
• CORP-DC01.ENTERPRISE.LOCAL — Domain Controller targeted in brute-force password spraying (EID 4625) and network share access.
• WKSTN-USER01.ENTERPRISE.LOCAL — User workstation where sensitive files were accessed via JumpLists.
• SRV-APP01.ENTERPRISE.LOCAL — Member application server where unauthorized account modifications occurred.

👤 Impacted & Targeted User Accounts:
• 👤 Administrator / Admin (Administrative) — Targeted in password spraying and account creation.
• 👤 jdoe / asmith (Standard Users) — Workstation profiles accessed via JumpLists.

📜 Master Artifact Tool Citations:
• Authentication & Logons: EvtxECmd
• User File Access Trails: LECmd
• Program Execution: PECmd
```

### Key Assistant Features:
* **Hybrid Multi-Source Retrieval:** Queries the SQLite ledger, specialist reports, ChromaDB vector store, and SANS/NIST incident playbooks simultaneously.
* **Scratchpad Leak Protection:** Filters out internal LLM reasoning tokens and thought buffers (`<think>...</think>`) to deliver clean, professional answers.
* **Conceptual Cyber Knowledge:** Answers tactical questions like *"What are the top 10 SANS recommendations for this lateral movement pattern?"* tailored to the active case.

---

## 🔒 Immutable Evidence Lockbox (SQLite Ledger)

To maintain legal chain of custody, all parsed forensic events are written to `AE_Forensic.db`:
* **Tamper-Proof SQLite Triggers:** Built with `BEFORE UPDATE` and `BEFORE DELETE` abort triggers to prevent retroactive modification.
* **Deterministic Event Identification:** Every extracted event receives a unique, indexed `EVID-XXXX` key.
* **High-Concurrency WAL Mode:** Utilizes Write-Ahead Logging for rapid indexing and simultaneous Q&A retrieval.

---

## 🧠 Recommended AI Models & Local Hardware Setup

The platform is designed to run locally using [Ollama](https://ollama.com/) across heterogeneous model tiers:

```bash
# 1. Lead Threat Reasoning & Auditor Model (Recommended for Deep Cybersecurity Reasoning)
ollama pull CyberCrew/notmythos-8b:latest

# 2. Lead Synthesis & Verifier Models (Alternative High-Capacity Models)
ollama pull axonvertex/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0_24K
ollama pull qwen3.5:9b-mlx

# 3. High-Speed Specialist Sub-Agent Extraction Model
ollama pull qwen2.5-coder:3b

# 4. Dense Vector Retrieval Embedding Model
ollama pull bge-m3:latest
```

### Recommended Heterogeneous Multi-Model Sequence:
* **Lead Synthesis Drafter (`qwen3.5:9b-mlx`):** Handles high-density context and maintains temporal coherence across multi-source CSV inputs (`EvtxECmd`, `LECmd`, `PECmd`, `$MFT`) without inventing breakout times or leaving unfilled prompt tokens.
* **Lead Auditor & Verifier (`CyberCrew/notmythos-8b:latest`):** Restricted to adversarial verification and quality checking of existing drafts. Leverages cybersecurity fine-tuning to validate MITRE ATT&CK mappings, evidence citations, and tactical terminology.
* **Specialist Sub-Agent Extraction (`qwen2.5-coder:3b`):** Fast, low-overhead model optimized for structured extraction tasks (JSON, CSV triage, and regex-based event grouping).
* **Dense Retrieval Embeddings (`bge-m3:latest`):** High-performing multi-lingual dense embedding model for ChromaDB vector retrieval and chatbot context indexing.

### Production Pipeline Safeguards & Orchestration Hardening:
1. **Deterministic Regex Gate on the Auditor (`lint_audit_report`):** Programmatic verification check catching unfilled brackets or prompt template tokens (`[insert date]`, `[insert timeframe]`, `[Hostname]`, `[Target]`, `[TODO ...]`) before approving audit reports.
2. **Entity Whitelisting for Accounts & Hosts:** Programmatic set intersection and exclusion against Active Directory built-in groups (`Print Operators`, `Builtin\Users`, `Remote Desktop Users`, `Hyper-V Administrators`) and Windows Event Log channels (`Application`, `Security`, `System`) to prevent models from misidentifying groups or channels as compromised user accounts or hostnames.
3. **Hard Temperature Lock (`0.0`):** Enforces `temperature: 0.0` across synthesis, extraction, and verification engines to eliminate stochastic hallucinations and preserve strict evidentiary grounding.

---

## 🚀 Quick Start & Launch Guide (`Run_AI.sh`)

### 1. Prerequisites
* **macOS (Apple Silicon M1/M2/M3/M4)** or **Linux/Windows** with Python 3.10+
* **Ollama** installed and running (`ollama serve`).

### 2. Launching the Platform
Execute the pre-configured launcher script:
```bash
chmod +x Run_AI.sh
./Run_AI.sh
```

#### 🛠️ What `Run_AI.sh` Configures Automatically:
* 📦 **Dependency Check:** Automatically installs and verifies all required packages from `requirements.txt`.
* 🧹 **Cache Clearance:** Purges stale `.pyc` and `__pycache__` artifacts to ensure clean execution.
* ⚡ **GPU Acceleration (`OLLAMA_FLASH_ATTENTION=1`):** Enables Flash Attention for rapid inference.
* 🧠 **VRAM Memory Protection (`OLLAMA_MAX_LOADED_MODELS=1` & `OLLAMA_NUM_PARALLEL=1`):** Caps active GPU memory safely (~15GB) to prevent out-of-memory crashes on local workstations.
* ⏱️ **Model Warm-Up (`OLLAMA_KEEP_ALIVE=10m`):** Maintains models in memory to eliminate cold-start latencies.

Once launched, open your web browser at **`http://localhost:8501`**.

---

## 🧪 Automated Verification & Integrity Testing

The codebase includes an automated unit testing suite:
```bash
python3 -m unittest discover tests -v
```

### Why Automated Testing is Built In:
* **Pre-Flight Inspection:** Validates the entire data parsing, username extraction, timeline building, and synthesis pipeline in **~0.1 seconds**.
* **Zero Regression Guarantee:** Confirms that updates to prompts or models never introduce table syntax errors, invalid epoch dates (`1970-01-01`), or placeholder text.
* **All 21 Test Scenarios Passing (100%):**
  - ✅ `test_bullet_and_block_parsing_resilience`
  - ✅ `test_answer_question_multi_turn`
  - ✅ `test_database_failed_logon_corroboration`
  - ✅ `test_eid_4672_human_admin_preserved`
  - ✅ `test_hostname_validation`
  - ✅ `test_verifier_node_strict_timestamp_and_host_audit`
  - ✅ `test_timeline_markdown_table_formatting_resilience`
  - ✅ `test_infuse_real_telemetry_zero_truncation`

---

*Copyright (c) 2026 Arzan Elchidana. Built for DFIR professionals, incident response teams, and digital forensic examiners worldwide.*
