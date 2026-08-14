# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🔑 Registry & ShellBags Specialist Agent - Hybrid Pre-Filtering Engine
# ==============================================================================
# core/agents/registry_agent.py

import re
from datetime import datetime
from langchain_core.prompts import ChatPromptTemplate

REGISTRY_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🔑 Registry & ShellBags Specialist Agent analyzing Windows Registry hives and ShellBags folder traversal trails.
Your task is to analyze the pre-filtered Registry artifacts below and synthesize persistence keys, credential theft traces, and folder navigation trails.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED REGISTRY EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Detail all Run/RunOnce keys, service modifications, Sysinternals PsExec EulaAccepted keys, WMI autologger persistence, and ShellBags folder navigation trails.
2. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS`)
   - Computer / Hostname
   - Key Path / Value Name / Value Data
   - Matched Threat Rule / Heuristic
3. If no anomalous registry activity exists in the batch, output strictly: "No anomalous domain activity recorded."
""")


def parse_registry_line_python(line: str) -> dict:
    """Parses key path, value data, timestamps, and hostname from RECmd / Registry log lines."""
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

    # Extract Key Path
    key_path = "N/A"
    kp_match = re.search(r'(?:KeyPath|Key Path|Key)[:=]\s*["\']?([^\s,;"]+)', line_str, re.IGNORECASE)
    if kp_match:
        key_path = kp_match.group(1)

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S") if dt_obj else "1970-01-01 00:00:00",
        "computer": computer,
        "key_path": key_path,
        "raw_line": line_str
    }


def pre_filter_registry_events(batch_text: str) -> str:
    """Filters Registry / ShellBags records against Knowledge.yaml persistence & traversal heuristics and sorts chronologically."""
    REGISTRY_PATTERNS = [
        # Persistence Keys
        (r"software\\microsoft\\windows\\currentversion\\run", "🔑 [Persistence: Registry Run Key Modification]"),
        (r"software\\microsoft\\windows\\currentversion\\runonce", "🔑 [Persistence: Registry RunOnce Key Modification]"),
        (r"system\\currentcontrolset\\services", "⚡ [Persistence: System Service Registry Modification]"),
        
        # WMI Autologger & Persistence
        (r"control\\wmi\\autologger", "📌 [Persistence: WMI Autologger Registry Key]"),
        
        # Sysinternals & PsExec Trace
        (r"sysinternals\\psexec\\eulaaccepted", "🚨 [PsExec Activity: EulaAccepted Registry Key Set]"),
        
        # ShellBags Folder Traversal
        (r"shell\\bags", "📂 [ShellBags: User Folder Traversal Navigation Trail]"),
        (r"usrclass\.dat", "📂 [ShellBags: USRCLASS.DAT Folder Browsing Record]"),
        
        # UserAssist Execution Trace
        (r"userassist", "⚙️ [Execution Trace: UserAssist Executable Launch Record]"),
        
        # Credential Theft
        (r"security\\cache", "🚨 [Credential Theft: Cached Domain Credentials (mscash2)]")
    ]

    parsed_events = []
    lines = batch_text.split("\n")

    for line in lines:
        parsed = parse_registry_line_python(line)
        if not parsed:
            continue

        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        for pat, tag in REGISTRY_PATTERNS:
            if re.search(pat, line_lower):
                matched_rule = tag
                break

        if not matched_rule and any(kw in line_lower for kw in ["recmd", "registry", "ntuser", "mounteddevices"]):
            matched_rule = "🔑 [Registry Artifact Trace]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Key: {ev['key_path']} | "
        f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_registry_shellbags_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Executes the 🔑 Registry & ShellBags Specialist Agent with Python Pre-Filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_registry_events(batch_text)
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = REGISTRY_PROMPT | map_llm
    
    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
