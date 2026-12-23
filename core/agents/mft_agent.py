# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 📁 MFT FileSystem Specialist Agent - Timeframe & Anomaly Corroboration Engine
# ==============================================================================
# core/agents/mft_agent.py

import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from langchain_core.prompts import ChatPromptTemplate

MFT_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 📁 MFT FileSystem Specialist Agent analyzing Master File Table ($MFT) forensic artifacts.
Your task is to analyze all pre-filtered MFT events below, corroborating threat rules and reconstructing file creations, modifications, and timestomping anomalies.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED MFT EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Detail all suspicious file drops, webshells, staging archives, and timestomping anomalies ($SI creation < $FN creation or SI fractional seconds all zero).
2. Document ALL file creations/modifications occurring within the incident timeframe window.
3. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS` UTC)
   - Computer / Hostname
   - Full File Path ($MFT File Path)
   - Timestomp / ADS / WebShell / Baseline Indicator Flag
   - Source CSV File
4. If no anomalous file activity exists in the batch, output strictly: "No anomalous domain activity recorded."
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


def parse_mft_line_python(line: str) -> Optional[Dict[str, Any]]:
    """Parses file path, timestamps ($SI / $FN), source CSV, and flags timestomping anomalies from MFTECmd lines."""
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
    source_csv = "MFTECmd_$MFT.csv"
    csv_match = re.search(r'(?:Source_CSV_File|Source File)[:=]\s*([a-zA-Z0-9_\-\.]+\.csv)', line_str, re.IGNORECASE)
    if csv_match:
        source_csv = csv_match.group(1).strip()

    # 4. Extract File Path (Supports MFTECmd ParentPath + FileName with spaces, UNC shares, and relative .\\ paths)
    file_path = "N/A"
    pp_m = re.search(r'ParentPath[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    fn_m = re.search(r'FileName[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    if fn_m:
        fn_val = fn_m.group(1).strip(' "\'\t')
        pp_val = pp_m.group(1).strip(' "\'\t') if pp_m else ""
        if pp_val and pp_val.lower() not in ("n/a", "none", "null", "."):
            pp_clean = re.sub(r'^\.[\\/]+', 'C:\\\\', pp_val)
            file_path = pp_clean.rstrip('\\/') + '\\' + fn_val.lstrip('\\/')
        elif fn_val:
            file_path = fn_val
    if file_path == "N/A":
        # Exclude SourceFile field before matching raw paths
        scrubbed = re.sub(r'SourceFile[:=]\s*[^|\r\n]+', '', line_str, flags=re.IGNORECASE)
        fp_match = re.search(r'([a-zA-Z]:\\[^|"\r\n]+|\\\\[^|"\r\n]+|\.\\[^|"\r\n]+)', scrubbed, re.IGNORECASE)
        if fp_match:
            file_path = fp_match.group(1).strip()

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S"),
        "computer": computer,
        "file_path": file_path,
        "source_csv": source_csv,
        "raw_line": line_str
    }


def pre_filter_mft_events(batch_text: str, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Filters MFT records against Knowledge.yaml timestomping & file path heuristics and strictly enforces timeframe window."""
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
        
        # Timestomping Heuristic Flags (MFTECmd SI<FN boolean column, uSecZeros boolean column, or .0000000 timestamps)
        (r"si<fn[:=]\s*true", "🚨 [MFT Timestomping Detected: $SI Creation < $FN Creation (MITRE T1070.006)]"),
        (r"useczeros[:=]\s*true", "⚠️ [MFT Anomaly: SI Fractional Seconds All Zeros - Timestomping Flag]"),
        (r"\.0000000\b", "⚠️ [MFT Anomaly: SI Fractional Seconds All Zeros - Timestomping Flag]"),
        (r"si\s*<\s*fn", "⚠️ [MFT Anomaly: $SI Creation Time < $FILE_NAME Creation Time - Timestomping Flag]")
    ]

    start_time, end_time = extract_timeframe_window(case_context)
    dynamic_rules = extract_dynamic_rule_indicators(playbook_text, sigma_rules)

    parsed_events = []
    lines = batch_text.splitlines()

    for line in lines:
        parsed = parse_mft_line_python(line)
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
            for pat, tag in MFT_PATTERNS:
                if re.search(pat, line_lower):
                    matched_rule = tag
                    break

        # Retain if within timeframe or matches executable/archive
        if not matched_rule:
            if any(ext in line_lower for ext in [".exe", ".ps1", ".vbs", ".bat", ".zip", ".rar", ".7z", ".dll"]):
                matched_rule = "📁 [MFT Executable / Archive File Interaction]"
            elif start_time and end_time:
                matched_rule = "📁 [MFT File Creation / Modification Trail]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"])

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Path: {ev['file_path']} | "
        f"Rule: {ev['matched_rule']} | Source_CSV_File: {ev['source_csv']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_mft_agent(batch_text: str, map_llm, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Executes the 📁 MFT Specialist Agent with timeframe and rule pre-filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_mft_events(
        batch_text=batch_text,
        case_context=case_context,
        playbook_text=playbook_text,
        sigma_rules=sigma_rules
    )
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE TIMEFRAME & INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = MFT_PROMPT | map_llm

    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
