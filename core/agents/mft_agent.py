# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 📁 MFT FileSystem Specialist Agent - Hybrid Pre-Filtering Engine
# ==============================================================================
# core/agents/mft_agent.py

import re
from datetime import datetime
from langchain_core.prompts import ChatPromptTemplate

MFT_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 📁 MFT FileSystem Specialist Agent analyzing Master File Table ($MFT) forensic artifacts.
Your task is to analyze the pre-filtered MFT events below and synthesize file creation, timestomping, and staging findings.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED MFT EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Detail all suspicious file drops, webshells, staging archives, and timestomping anomalies ($SI creation < $FN creation or SI fractional seconds all zero).
2. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS`)
   - Computer / Hostname
   - Full File Path ($MFT File Path)
   - Timestomp / ADS / WebShell Indicator Flag
3. If no anomalous file activity exists in the batch, output strictly: "No anomalous domain activity recorded."
""")


def parse_mft_line_python(line: str) -> dict:
    """Parses file path, timestamps ($SI / $FN), and flags timestomping anomalies from MFTECmd lines."""
    line_str = line.strip()
    if not line_str or len(line_str) < 5:
        return None

    # Extract Timestamp
    dt_obj = None
    ts_match = re.search(r'\b(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b', line_str)
    if ts_match:
        ts_str = ts_match.group(1).replace('T', ' ')
        try:
            dt_obj = datetime.strptime(ts_str.split('.')[0], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            dt_obj = None

    # Extract Computer Hostname
    computer = "Unknown_Host"
    comp_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # Extract File Path
    file_path = "N/A"
    fp_match = re.search(r'([a-zA-Z]:\\[^\s,;"]+)', line_str, re.IGNORECASE)
    if fp_match:
        file_path = fp_match.group(1)

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S") if dt_obj else "1970-01-01 00:00:00",
        "computer": computer,
        "file_path": file_path,
        "raw_line": line_str
    }


def pre_filter_mft_events(batch_text: str) -> str:
    """Filters MFT records against Knowledge.yaml timestomping & file path heuristics and sorts chronologically."""
    MFT_PATTERNS = [
        # Web Shell Drops
        (r"c:\\inetpub\\wwwroot\\", "🚨 [WebShell Staging Path: C:\\inetpub\\wwwroot]"),
        (r"\.(?:aspx|ashx|asmx|php|jsp)\b", "🚨 [WebShell File Extension Detected]"),
        
        # Credential Dumps & Staging
        (r"\.dmp\b", "🚨 [LSASS Process Dump File Drop]"),
        (r"c:\\users\\public\\", "🚨 [Suspicious Staging Path: C:\\Users\\Public]"),
        (r"c:\\programdata\\", "🚨 [Suspicious Staging Path: C:\\ProgramData]"),
        (r"appdata\\local\\temp\\", "🚨 [Temp Staging Path: AppData\\Local\\Temp]"),
        
        # Alternate Data Streams & Zone Identifier
        (r":zone\.identifier", "ℹ️ [Downloaded File Zone.Identifier ADS]"),
        (r":[\w\.\-]+\.(?:ps1|bat|exe|vbs)\b", "🚨 [Alternate Data Stream Executable Payload]"),
        
        # Timestomping Heuristic Flags
        (r"\.0000000\b", "⚠️ [MFT Anomaly: SI Fractional Seconds All Zeros - Timestomping Flag]"),
        (r"si\s*<\s*fn", "⚠️ [MFT Anomaly: $SI Creation Time < $FILE_NAME Creation Time - Timestomping Flag]")
    ]

    parsed_events = []
    lines = batch_text.split("\n")

    for line in lines:
        parsed = parse_mft_line_python(line)
        if not parsed:
            continue

        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        for pat, tag in MFT_PATTERNS:
            if re.search(pat, line_lower):
                matched_rule = tag
                break

        if not matched_rule and any(ext in line_lower for ext in [".exe", ".ps1", ".vbs", ".bat", ".zip", ".rar", ".7z"]):
            matched_rule = "📁 [MFT Executable / Archive File Interaction]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Path: {ev['file_path']} | "
        f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_mft_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Executes the 📁 MFT Specialist Agent with Python Pre-Filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_mft_events(batch_text)
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = MFT_PROMPT | map_llm
    
    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
