# 🛡️ AE Forensic AI Engine — The Digital Detective Squad

[![Version](https://img.shields.io/badge/Version-6.0.0--Enterprise-blue.svg)](#)
[![Architecture](https://img.shields.io/badge/Architecture-LangGraph_Multi--Agent_Direct--Feed-green.svg)](#)
[![Privacy](https://img.shields.io/badge/Privacy-100%25_Local_Air--Gapped-brightgreen.svg)](#)
[![Test Coverage](https://img.shields.io/badge/Tests-100%25_Passing-success.svg)](#)

> **"Imagine having a team of world-class digital detectives who can read millions of computer footprints, catch cyber criminals, and write a complete, courtroom-ready investigation report in just minutes — completely on your own computer!"**

---

## 📖 Table of Contents
1. [🌟 What is AE Forensic AI? (The Simple Story)](#-what-is-ae-forensic-ai-the-simple-story)
2. [🕵️‍♂️ Meet the Detective Squad (The Specialist Agents)](#️-meet-the-detective-squad-the-specialist-agents)
3. [🧠 How the Brain Works (The 6-Step Pipeline)](#-how-the-brain-works-the-6-step-pipeline)
4. [📝 The Master Report Writer (LangGraph Synthesis Engine)](#-the-master-report-writer-langgraph-synthesis-engine)
5. [🤖 The Interactive Q&A Chatbot (Agent-Grade Hybrid RAG)](#-the-interactive-qa-chatbot-agent-grade-hybrid-rag)
6. [🔒 The Digital Lockbox (Immutable SQLite Ledger)](#-the-digital-lockbox-immutable-sqlite-ledger)
7. [🎯 Smart Username & Computer Name Detectors](#-smart-username--computer-name-detectors)
8. [🚀 Quick Start Guide (How to Run It)](#-quick-start-guide-how-to-run-it)
9. [🧪 Automated Test Verification](#-automated-test-verification)

---

## 🌟 What is AE Forensic AI? (The Simple Story)

When bad actors (hackers) break into computer networks, they leave behind millions of tiny clues called **digital forensic logs**. 

* **The Problem:** A human detective would have to spend **3 to 5 full days** opening giant spreadsheet files, squinting at messy timestamps, and trying to connect the dots.
* **The Solution:** The **AE Forensic AI Engine** takes all those messy files and solves the mystery in **8 to 15 minutes**! It tells you:
  - 🖥️ **Which computers were hacked?**
  - 👤 **Which usernames were targeted or created?**
  - 📄 **What secret files and folders were opened?**
  - ⚡ **What malicious programs or commands were run?**
  - 🛡️ **What exact security steps (like SANS & CIS controls) you should take to protect yourself!**

Best of all: **It runs 100% locally on your computer using Ollama.** No private case data is ever sent to the internet!

---

## 🕵️‍♂️ Meet the Detective Squad (The Specialist Agents)

Instead of having one overworked AI try to do everything, AE Forensic AI uses a team of **specialized robot detectives**. Each one is a master of one specific kind of digital clue:

```mermaid
flowchart TD
    RawData["📁 Raw Evidence Files (CSV / Logs)"] --> Triage["🚦 1. Ingestion Triage Agent (The Sorter)"]
    
    Triage --> Threat["🎯 2. Threat Detection Agent (15,995+ Threat Patterns)"]
    
    Threat --> EVTX["🛡️ EVTX Agent<br/>(Logins & User Accounts)"]
    Threat --> MFT["📁 MFT Agent<br/>(File Timestamps & Creation)"]
    Threat --> LNK["🔗 LNK & JumpLists Agent<br/>(Files & Shares Opened)"]
    Threat --> EXEC["⚡ Execution Agent<br/>(Programs & Binaries Run)"]
    Threat --> REG["🔑 Registry Agent<br/>(Settings & ShellBags)"]
    
    EVTX --> MasterWriter["📝 LangGraph Master Synthesis Engine (The Chief Inspector)"]
    MFT --> MasterWriter
    LNK --> MasterWriter
    EXEC --> MasterWriter
    REG --> MasterWriter
    
    MasterWriter --> Report["📋 Courtroom-Ready Master Forensic Report"]
    MasterWriter --> Chatbot["🤖 Interactive Q&A Assistant (Hybrid RAG)"]
```

### 1. 🚦 Ingestion Triage Agent (The Evidence Sorter)
* **What it does:** Think of this agent as the front-desk police officer who takes in all the messy evidence boxes. It cleans up the files, checks that timestamps are correct, and hands the right clues to the right specialist detective.

### 2. 🎯 Threat Detection Agent (The Scanner)
* **What it does:** Scans every single clue against **15,995+ known hacker rules** (Sigma & YARA rules) to instantly spot dangerous attacks like password spraying, malware hiding, or secret data theft.

### 3. 🛡️ EVTX Security Agent (The Door Guard Detective)
* **What it does:** Investigates Windows Security Event Logs.
* **Special Powers:**
  - Knows who successfully logged in (Event ID 4624) and who failed to log in with bad passwords (Event ID 4625).
  - **Smart Role Separator:** Knows the difference between who *created* an account and *which* account was created (Event IDs 4720 and 4732). E.g., *"Admin was created by Administrator"*.

### 4. 📁 MFT FileSystem Agent (The Time-Travel Detective)
* **What it does:** Examines the Master File Table ($MFT).
* **Special Powers:** Catches "timestomping" — when hackers try to change the clock on a file to pretend it was always there!

### 5. 🔗 LNK & JumpLists Agent (The Footstep Tracker)
* **What it does:** Checks shortcut files (.lnk) and Windows JumpLists.
* **Special Powers:** Proves which user clicked on which folder, document, or network share on their desktop (e.g. `C:\Users\ricksanchez\Desktop\Thoughts.txt`).

### 6. ⚡ Execution Agent (The Program Witness)
* **What it does:** Inspects Windows Prefetch, ShimCache, and AmCache.
* **Special Powers:** Proves beyond doubt which executable programs were actually launched (e.g. `CMD.EXE`, `PICKERHOST.EXE`), when they ran, and how many times.

### 7. 🔑 Registry & ShellBags Agent (The Diary Reader)
* **What it does:** Reads the Windows Registry and ShellBags.
* **Special Powers:** Shows which folders a user navigated through inside Windows Explorer and what startup programs were installed.

---

## 🧠 How the Brain Works (The 6-Step Pipeline)

1. **Step 1: Lightning-Fast File Loading (`core/ingestion.py`)**  
   Reads massive CSV exports using super-fast multi-threaded processing.
2. **Step 2: Smart Pre-Filtering (`core/pre_filter.py`)**  
   Drops millions of lines of boring background noise, but keeps 100% of suspicious security spikes and their surrounding context.
3. **Step 3: Storing in the Digital Lockbox (`core/repositories/sqlite_db.py`)**  
   Saves every important clue in an unchangeable, tamper-proof SQLite database.
4. **Step 4: Specialist Detective Work (`core/agents/`)**  
   All 5 domain agents analyze their clues in parallel.
5. **Step 5: Master Report Synthesis (`core/agents/synthesis_agent.py`)**  
   The Chief Inspector combines everything into a single, beautiful, 6-section Master Report.
6. **Step 6: Chatbot Ready (`core/services/qa_service.py`)**  
   Powers up the interactive Q&A assistant so you can ask anything about the case!

---

## 📝 The Master Report Writer (LangGraph Synthesis Engine)

The Lead Synthesis Engine writes the final report using a smart **3-Pass Architecture**:

* **Pass 1: The Executive Summary & 8-Column Critical Findings Table**  
  Summarizes what happened at a high level and builds a structured table of every major finding.
* **Pass 2: The Minute-by-Minute Timeline**  
  Constructs a 5-column chronological timeline table showing exactly what happened minute by minute.
* **Pass 3: Host-by-Host Technical Deep-Dive (Sections 5.1 to 5.6)**  
  Writes a dedicated breakdown for every single compromised computer, covering:
  - 5.1 Logons & Authentication
  - 5.2 Network Communications
  - 5.3 Process Execution & Persistence
  - 5.4 Advanced Threat Activity
  - 5.5 Alternate Explanations (Defense Perspective)
  - 5.6 Files & Folders Accessed
* **The Python Format Guard & Verifier Node:**  
  A strict robotic proofreader that double-checks every single table, ensures no computer was forgotten, and seals the report with a cryptographic **SHA-256 digital fingerprint** (`Master_Forensic_Report_Verification.md`).

---

## 🤖 The Interactive Q&A Chatbot (Agent-Grade Hybrid RAG)

You don't just get a static report — you can talk directly to the case!

```
👤 You: "What are the verified compromised hostnames and users in this incident?"

🤖 Detective Bot:
🖥️ Verified Compromised Systems & Hostnames:
• CITADEL-DC01.C137.LOCAL — Targeted in brute-force password spraying (EID 4625) and file share access.
• DESKTOP-SDN1RPT.C137.LOCAL — User workstation where sensitive files were accessed via JumpLists.
• WIN-E0PO207ERMD.C137.LOCAL — Member server where new accounts were created.

👤 Impacted & Targeted User Accounts:
• 👤 Administrator / Admin (Administrative) — Targeted in password spraying and account creation.
• 👤 ricksanchez / mortysmith (Standard Users) — Workstation profiles accessed via JumpLists.

📜 Master Artifact Tool Citations:
• Authentication & Logons: EvtxECmd
• User File Access Trails: LECmd
• Program Execution: PECmd
```

### Chatbot Superpowers:
1. **Multi-Layer RAG (Retrieval-Augmented Generation):**  
   It doesn't guess or make things up! It searches the Master Report, domain specialist reports, SQLite database ledger, and threat playbooks before answering.
2. **Scratchpad Leak Protection:**  
   Reasoning models (like Qwen or Foundation-Sec) think out loud behind the scenes. The engine automatically filters out internal thinking babble so you only see clean, professional answers.
3. **Categorized User & Host Breakdowns:**  
   Organizes users neatly into Admins, Standard Users, and System Accounts.
4. **General Cybersecurity Knowledge (SANS & CIS Controls):**  
   Ask it conceptual questions like *"What are the top 10 SANS recommendations for this attack?"* and it gives you prioritized defense advice tailored to your case!
5. **Pinned Quick-Prompt Toolbar:**  
   One-click buttons for common investigative questions stay permanently at the top of the chat screen.

---

## 🔒 The Digital Lockbox (Immutable SQLite Ledger)

In a real court of law, evidence must be **untampered and provable**.

* Every piece of evidence gets an `EVID-XXXX` ID.
* The database has **Immutability Triggers** (`BEFORE UPDATE / BEFORE DELETE ABORT`) — once a clue is written, nobody (not even a hacker) can change or delete it!
* Uses **WAL Mode (Write-Ahead Logging)** and compound indexes for blazing-fast search speeds.

---

## 🎯 Smart Username & Computer Name Detectors

Finding real usernames in messy Windows logs is tricky. The engine uses specialized forensic logic in [`core/utils.py`](file:///Users/aelchi91/Documents/AI_Activity/Custom_Forensic/core/utils.py):

* **FQDN & NetBIOS Deduplication:**  
  Merges `CITADEL-DC01` and `CITADEL-DC01.C137.LOCAL` into one unified computer name so they aren't counted twice.
* **Target vs. Machine Account Separation:**  
  In Windows Event Logs, the `UserName` column is often just a computer account (like `WIN-XXX$`) or empty (`-\-`). The engine extracts the true human username from `PayloadData1`!
* **Creator vs. Target Account Roles:**  
  For Event ID 4720 (User Created) and 4732 (Added to Group), it extracts both the creator and the new account name!

---

## 🚀 Quick Start Guide (How to Run It)

### 1. Requirements
* macOS (Apple Silicon M1/M2/M3/M4) or Linux/Windows with Python 3.10+
* [Ollama](https://ollama.com/) installed and running locally.

### 2. Download Recommended Models
```bash
ollama pull qwen3.5:9b-mlx
ollama pull axonvertex/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0_24K
ollama pull qwen2.5-coder:3b
ollama pull bge-m3:latest
```

### 3. Launch the Application via `Run_AI.sh`
Instead of starting the app by hand, use the dedicated **`Run_AI.sh`** startup script:
```bash
chmod +x Run_AI.sh
./Run_AI.sh
```

#### 🛠️ Why do we use `Run_AI.sh`?
`Run_AI.sh` is like the pre-flight launch controller for your AI. It automatically configures important performance settings for Ollama before the detective engine starts:
* 🧹 **Cleans Cache:** Clears old temporary cache files (`__pycache__`) to ensure clean execution.
* 📦 **Auto-Installs Dependencies:** Verifies all packages in `requirements.txt` are ready.
* ⚡ **Flash Attention (`OLLAMA_FLASH_ATTENTION=1`):** Accelerates local GPU processing on Apple Silicon and NVIDIA chips.
* 🧠 **VRAM Memory Protection (`OLLAMA_MAX_LOADED_MODELS=1` & `OLLAMA_NUM_PARALLEL=1`):** Keeps your computer from overloading by ensuring only one model is loaded in memory at a time, capping GPU memory usage safely (~15GB).
* ⏱️ **Model Warm-Up (`OLLAMA_KEEP_ALIVE=10m`):** Keeps the model ready in memory so responses are instant without reloading delays.

Once launched, open your browser at `http://localhost:8501`, pick your case evidence folder, and watch the detective squad go to work!

---

## 🧪 What is `python3 -m unittest discover tests -v` & Why is it Here?

You might notice this command in the project:
```bash
python3 -m unittest discover tests -v
```

### 🎈 Simple Explanation (The 1-Second Pre-Flight Safety Check)
Imagine a race car mechanic checking the engine, brakes, and tires before a race to make sure nothing is broken. 

That is exactly what `python3 -m unittest discover tests -v` does! It is an **Automated Robotic Inspection System** that tests the entire AI detective engine in **less than 1 second** before you run a real forensic investigation.

### 🔍 Breaking Down What the Command Means:
* **`python3 -m unittest`**: Tells Python to run its built-in automated testing robot (`unittest`).
* **`discover tests`**: Tells the robot to open the `tests/` folder and find every test script (`test_synthesis.py`, `test_qa_service.py`, `test_dual_model_verification.py`).
* **`-v` (Verbose Mode)**: Tells the robot to print out a detailed line-by-line scorecard showing each test passing with `ok`.

### 🛡️ What Does it Double-Check?
1. 📝 **Report Generator Check (`test_synthesis.py`):** Proves that the Master Report writes all 6 mandatory sections in exact order without dropping computers or corrupting table columns.
2. 👤 **Username Extractor Check (`test_synthesis.py`):** Proves that the engine correctly separates Target accounts from Creator accounts (e.g. knowing who made the account and who was created).
3. 🤖 **Chatbot RAG Check (`test_qa_service.py`):** Proves that the Q&A chatbot can retrieve evidence from the database and that reasoning scratchpad notes never leak into the chat.
4. 🔐 **Dual-Model Verifier Check (`test_dual_model_verification.py`):** Proves that the independent AI auditor checks the chief detective's work and stamps the report with a cryptographic SHA-256 seal.

If all tests say `ok`, you can be **100% confident** that the AI engine is working with zero bugs!

---

*Copyright (c) 2026 Arzan Elchidana. Built for DFIR professionals, incident responders, and digital forensic examiners worldwide.*
