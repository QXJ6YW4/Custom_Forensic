# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🔗 LNK & JumpLists Access Specialist Agent - Hybrid Pre-Filtering Engine
# ==============================================================================
# core/agents/lnk_agent.py

import re
from datetime import datetime
from langchain_core.prompts import ChatPromptTemplate

LNK_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🔗 LNK & JumpLists Access Specialist Agent analyzing shortcut files (.lnk) and JumpLists (AutomaticDestinations / CustomDestinations).
Your task is to analyze the pre-filtered shortcut artifacts below and synthesize file access, staging traversal, and network share access trails.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED LNK & JUMPLIST EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Detail all user document interactions, staging folder access, removable media trails, and UNC network share targets (`\\\\`).
2. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS`)
   - Computer / Hostname
   - Target File Path / Local Path / UNC Network Share
   - User Account (if extracted from path or metadata)
3. If no anomalous shortcut activity exists in the batch, output strictly: "No anomalous domain activity recorded."
""")


def parse_lnk_line_python(line: str) -> dict:
    """Parses target path, timestamps, user, and hostname from LECmd / JumpList log lines."""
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

    # Extract Target File Path / UNC Share
    target_path = "N/A"
    path_match = re.search(r'([a-zA-Z]:\\[^\s,;"]+|\\\\[^\s,;"]+)', line_str, re.IGNORECASE)
    if path_match:
        target_path = path_match.group(1)

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S") if dt_obj else "1970-01-01 00:00:00",
        "computer": computer,
        "target_path": target_path,
        "raw_line": line_str
    }


def pre_filter_lnk_events(batch_text: str) -> str:
    """Filters LNK / JumpList records against Knowledge.yaml share & file access heuristics and sorts chronologically."""
    LNK_PATTERNS = [
        # Network Shares & Mapped Drives
        (r"\\\\", "🚨 [LNK Target: UNC Network Share Path Access]"),
        (r"\b[e-z]:\\", "🔗 [LNK Target: Removable / Secondary Volume Drive Access]"),
        
        # Staging Folders
        (r"c:\\users\\public\\", "🚨 [LNK Target Staging: C:\\Users\\Public]"),
        (r"c:\\programdata\\", "🚨 [LNK Target Staging: C:\\ProgramData]"),
        (r"appdata\\local\\temp\\", "🚨 [LNK Target Staging: AppData\\Local\\Temp]"),
        
        # Staging Files
        (r"\.(?:zip|rar|7z|tar|gz)\b", "📦 [LNK Target: Compressed Archive Staging Access]"),
        (r"\.(?:txt|doc|docx|pdf|xls|xlsx)\b", "📄 [LNK Target: Document Access Trail]")
    ]

    parsed_events = []
    lines = batch_text.split("\n")

    for line in lines:
        parsed = parse_lnk_line_python(line)
        if not parsed:
            continue

        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        for pat, tag in LNK_PATTERNS:
            if re.search(pat, line_lower):
                matched_rule = tag
                break

        if not matched_rule and any(kw in line_lower for kw in ["recent", "automaticdestinations", "customdestinations", "lnk"]):
            matched_rule = "🔗 [Shortcut / JumpList Interaction]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Target: {ev['target_path']} | "
        f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_lnk_jumplist_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Executes the 🔗 LNK & JumpLists Specialist Agent with Python Pre-Filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_lnk_events(batch_text)
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = LNK_PROMPT | map_llm
    
    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
