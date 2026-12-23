# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🔑 Registry & ShellBags Specialist Agent - Timeframe & Key Corroboration Engine
# ==============================================================================
# core/agents/registry_agent.py

import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from langchain_core.prompts import ChatPromptTemplate

REGISTRY_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🔑 Registry & ShellBags Specialist Agent analyzing Windows Registry hives and ShellBags folder traversal trails.
Your task is to analyze all pre-filtered Registry artifacts below, corroborating threat rules and reconstructing persistence keys, credential theft traces, and folder navigation trails.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED REGISTRY EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Detail all Run/RunOnce keys, service modifications, Sysinternals PsExec EulaAccepted keys, WMI autologger persistence, and ShellBags folder navigation trails.
2. Document ALL registry and folder access activity occurring during the incident timeframe window.
3. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS` UTC)
   - Computer / Hostname
   - Key Path / Value Name / Value Data
   - Matched Threat Rule / Heuristic
   - Source CSV File
4. If no anomalous registry activity exists in the batch, output strictly: "No anomalous domain activity recorded."
""")


def extract_timeframe_window(case_context: str) -> Tuple[Optional[datetime], Optional[datetime]]:
    """Extracts start and end timestamps from case context or triage window."""
    if not case_context:
        return None, None

    ts_matches = re.findall(r'\b(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2})\b', case_context)
    if len(ts_matches) >= 2:
        try:
            dts = [datetime.strptime(m.replace('T', ' '), "%Y-%m-%d %H:%M:%S") for m in ts_matches[:2]]
            return min(dts), max(dts)
        except ValueError:
            pass
    return None, None


def extract_dynamic_rule_indicators(playbook_text: str, sigma_rules: str) -> List[Tuple[str, str]]:
    """Extracts dynamic rule indicators and keywords from Sigma and Playbook text."""
    indicators = []
    combined_rules = f"{playbook_text}\n{sigma_rules}"

    for line in combined_rules.splitlines():
        line_clean = line.strip()
        if not line_clean:
            continue
        if "title:" in line_clean.lower() or "name:" in line_clean.lower() or "rule" in line_clean.lower():
            rule_name = re.sub(r'^(?:title|name|rule)[:\-]\s*', '', line_clean, flags=re.IGNORECASE).strip(' "\'')
            if len(rule_name) > 3:
                indicators.append((rule_name.lower(), f"🚨 [SIGMA / PLAYBOOK: {rule_name}]"))

    return indicators


def parse_registry_line_python(line: str) -> Optional[Dict[str, Any]]:
    """Parses key path, value data, timestamps, source CSV, and hostname from RECmd / Registry log lines."""
    line_str = line.strip()
    if not line_str or len(line_str) < 5:
        return None

    # 1. Extract Timestamp
    dt_obj = None
    ts_match = re.search(r'\b(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b', line_str)
    if ts_match:
        ts_str = ts_match.group(1).replace('T', ' ')
        try:
            dt_obj = datetime.strptime(ts_str.split('.')[0], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            dt_obj = None

    # Strict Forensic Timestamp Enforcement: Reject lines without authentic incident timestamps or epoch dates
    if dt_obj is None or dt_obj.year <= 1970 or dt_obj.year > 2050:
        return None

    # 2. Extract Computer Hostname
    computer = "Unknown_Host"
    comp_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;|]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # 3. Extract Source CSV File
    source_csv = "RECmd_Output.csv"
    csv_match = re.search(r'(?:Source_CSV_File|Source File)[:=]\s*([a-zA-Z0-9_\-\.]+\.csv)', line_str, re.IGNORECASE)
    if csv_match:
        source_csv = csv_match.group(1).strip()

    # 4. Extract Key Path & Value Summary (Supports spaces in RECmd / ShellBags paths and values)
    key_path = "N/A"
    kp_match = re.search(r'(?:KeyPath|BatchKeyPath|BagPath|AbsolutePath|Key Path|Key)[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    if kp_match:
        key_path = kp_match.group(1).strip(' "\'\t')
    vn_match = re.search(r'(?:ValueName|BatchValueName)[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    vd_match = re.search(r'(?:ValueData|Value|ImagePath|ProgramName|TargetName)[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    if vn_match and vn_match.group(1).strip() not in ("", "N/A", "None"):
        key_path = f"{key_path} [{vn_match.group(1).strip()}]"
    if vd_match and vd_match.group(1).strip() not in ("", "N/A", "None"):
        key_path = f"{key_path} = {vd_match.group(1).strip()[:180]}"

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S"),
        "computer": computer,
        "key_path": key_path,
        "source_csv": source_csv,
        "raw_line": line_str
    }


def pre_filter_registry_events(batch_text: str, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Filters Registry / ShellBags records against Knowledge.yaml persistence & traversal heuristics and strictly enforces timeframe window."""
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

    start_time, end_time = extract_timeframe_window(case_context)
    dynamic_rules = extract_dynamic_rule_indicators(playbook_text, sigma_rules)

    parsed_events = []
    lines = batch_text.splitlines()

    for line in lines:
        parsed = parse_registry_line_python(line)
        if not parsed:
            continue

        # Strict timeframe enforcement
        if start_time and end_time and parsed["dt_obj"]:
            if not (start_time <= parsed["dt_obj"] <= end_time):
                continue

        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        # Check dynamic rules first
        for keyword, rule_tag in dynamic_rules:
            if keyword in line_lower:
                matched_rule = rule_tag
                break

        # Check static patterns
        if not matched_rule:
            for pat, tag in REGISTRY_PATTERNS:
                if re.search(pat, line_lower):
                    matched_rule = tag
                    break

        # Retain if within timeframe or matches registry trace
        if not matched_rule:
            if any(kw in line_lower for kw in ["recmd", "registry", "ntuser", "mounteddevices", "shellbags"]):
                matched_rule = "🔑 [Registry Artifact Trace]"
            elif start_time and end_time:
                matched_rule = "🔑 [Registry Key Modification Activity]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"])

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Key: {ev['key_path']} | "
        f"Rule: {ev['matched_rule']} | Source_CSV_File: {ev['source_csv']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_registry_shellbags_agent(batch_text: str, map_llm, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Executes the 🔑 Registry & ShellBags Specialist Agent with timeframe and rule pre-filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_registry_events(
        batch_text=batch_text,
        case_context=case_context,
        playbook_text=playbook_text,
        sigma_rules=sigma_rules
    )
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE TIMEFRAME & INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = REGISTRY_PROMPT | map_llm

    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
