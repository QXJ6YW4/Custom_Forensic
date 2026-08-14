# AE Forensic AI Engine - Ingestion Pipeline Architecture & Developer Guide

To successfully add or customize data sources in the **AE Forensic AI Engine**, it is essential to understand the journey a file takes from the moment an investigator uploads a CSV/TSV export to the moment the AI generates the final Master Report.

Think of the ingestion engine as a **high-speed multi-threaded factory assembly line** powered by Polars C/Rust SIMD processing. Every file entering the pipeline passes through 6 automated checkpoints.

---

## ⚙️ The 6 Ingestion Checkpoints (`core/ingestion.py`)

```mermaid
flowchart TD
    A["Raw Evidence CSV / TSV Upload"] 
    --> C0["Checkpoint 0: Delimiter & Encoding Auto-Detector (parse_csv_file)<br/>Auto-detects Tab '\\t', Semicolon ';', or Comma ','"]
    C0 --> C1["Checkpoint 1: Header Normalizer (COLUMN_ALIASES)<br/>Maps spaced headers to canonical PascalCase names"]
    C1 --> C2["Checkpoint 2: Identity Scanner (source_mappings)<br/>Matches headers to EVTX, MFT, LNK, AmCache, Prefetch, Registry, ShellBags"]
    C2 --> C3["Checkpoint 3: Time Synchronizer & Rust Pre-Sorter (Standardized_Time)<br/>Normalizes UTC timestamps & sorts chronologically in Rust SIMD"]
    C3 --> C4["Checkpoint 4: Noise Filter & Projection (keep_cols)<br/>Deduplicates columns & strips irrelevant hex/fluff"]
    C4 --> C5["Checkpoint 5: Vectorized Pre-Filter Engine (threat_regex)<br/>Scans 100% rows in SIMD Rust & preserves timeline context windows"]
    C5 --> C6["Checkpoint 6: In-Memory Text Packager (chunk_logs_to_memory_batches)<br/>Forms compact text blocks for Map-Reduce LLM Agents + Async ChromaDB Q&A"]
```

---

### 🔍 Checkpoint 0: Delimiter & Encoding Auto-Detector (`parse_csv_file`)
- **What it does:** Reads the first line of the file to auto-detect whether it uses **Tab (`\t`)** (e.g., KAPE / EZTools AmCache & LNK exports), **Semicolon (`;`)**, or **Comma (`,`)** delimiters.
- **Encoding Fallback:** Attempts native Polars Rust C-reader first, fallback to UTF-8 lossy, and finally Pandas `chardet` detection for legacy Latin-1/Windows-1252 files.

### 🏷️ Checkpoint 1: Header Normalizer (`COLUMN_ALIASES`)
- **What it does:** Standardizes spaced and variant headers from different export tools (KAPE, EZ Tools, Hayabusa, RECmd) into canonical PascalCase names.
  - Examples: `'Program Name'` ➔ `'ProgramName'`, `'File Size'` ➔ `'FileSize'`, `'Time Created'` ➔ `'TimeCreated'`.

### 🔎 Checkpoint 2: The Identity Scanner (`source_mappings`)
- **What it does:** Compares normalized headers against `source_mappings` to classify the log type (`evtx`, `mft`, `lnk`, `jumplist_auto`, `amcache_kape`, `prefetch`, `shimcache`, `registry_recmd`, `shellbags`).
- **Domain Triage Routing:** Automatically maps the classified log type to one of the 5 Specialist Sub-Agent domains (`evtx`, `mft`, `lnk_jumplist`, `execution`, `registry_shellbags`).

### ⏰ Checkpoint 3: Time Synchronizer & Rust Pre-Sorter (`Standardized_Time`)
- **What it does:** Takes the primary timestamp column (the 1st element in the matching `source_mappings` array) and normalizes it to a unified string format (`YYYY-MM-DD HH:MM:SS UTC`).
- **Rust SIMD Sorting:** Sorts all rows chronologically (`df.sort('Standardized_Time')`) before text batching.

### 🧹 Checkpoint 4: The Noise Filter & Deduplicator (`keep_cols`)
- **What it does:** Filters out unused hex dumps, raw flags, and blank columns to keep prompt payloads compact.
- **Deduplication:** Uses `available_cols = list(dict.fromkeys(...))` to eliminate duplicate projection errors.

### ⚡ Checkpoint 5: Vectorized SIMD Pre-Filter Engine (`threat_regex`)
- **What it does:** Evaluates feature columns against compiled threat patterns in C/Rust SIMD over all CPU cores.
- **Timeline Context Windowing:** Preserves `N-1..N+1` context rows for EVTX logs and `N-2..N+2` context rows for non-EVTX logs to maintain complete incident chain visibility.

### 📦 Checkpoint 6: In-Memory Text Packager (`chunk_logs_to_memory_batches`)
- **What it does:** Formats rows into high-density text strings (`File: X | Time: Y | Field: Z`) capped at `max_chars_per_batch=4000` (~1,000 tokens) for sub-second LLM processing.
- **Background Q&A Thread:** Launches a background thread to populate ChromaDB for Q&A without delaying report generation.

---

## 🛠️ How to Add a New Data Source (Example: Firewall Logs)

Suppose you have a CSV/TSV export of **Fortinet Firewall Logs** with columns: `date_time`, `src_ip`, `dst_ip`, `dst_port`, and `action`.

### Step 1: Add Header Aliases (Optional, if headers have spaces)
In `core/ingestion.py` under `COLUMN_ALIASES`:
```python
COLUMN_ALIASES = {
    'Date Time': 'DateTime',
    'Source IP': 'SrcIP',
    'Destination IP': 'DstIP',
    'Destination Port': 'DstPort',
}
```

### Step 2: Register Signature (`source_mappings`)
In `core/ingestion.py` under `source_mappings` (put the timestamp column **first**):
```python
source_mappings = {
    # Existing signatures ...
    'fortinet': ['DateTime', 'SrcIP', 'DstIP', 'DstPort', 'action'],
}
```

### Step 3: Map Source & Specialist Agent Domain
In `core/ingestion.py` under `SOURCE_CATEGORY` and `SPECIALIST_AGENT_DOMAINS`:
```python
SOURCE_CATEGORY['fortinet'] = 'firewall'
SPECIALIST_AGENT_DOMAINS['fortinet'] = 'evtx'  # Maps to Network/Security domain
```

### Step 4: Update Filter (`keep_cols`)
In `core/ingestion.py` under `keep_cols`:
```python
keep_cols = [
    # Existing columns ...
    'DateTime', 'SrcIP', 'DstIP', 'DstPort', 'action',
]
```

**That is all.** The engine will automatically detect the new file format, normalize timestamps, strip junk columns, apply SIMD pre-filtering, and pass the data directly to the Specialist Sub-Agents and Lead Synthesis AI!