# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# ⚡ Execution & Program Activity Specialist Agent - Timeframe & Binary Corroboration Engine
# ==============================================================================
# core/agents/execution_agent.py

import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from langchain_core.prompts import ChatPromptTemplate

EXECUTION_PROMPT = ChatPromptTemplate.from_template(r"""
You are the ⚡ Execution & Program Activity Specialist Agent analyzing process execution evidence (Prefetch, Amcache, ShimCache, BAM, Sysmon EID 1).
Your task is to analyze all pre-filtered, chronologically sorted execution artifacts below, corroborating threat rules and reconstructing the full program execution trail.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED EXECUTION EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Identify all executed binaries, LOLBAS abuse, staging tools, and command-line arguments.
2. Document ALL executable processes launched during the incident timeframe window.
3. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS` UTC)
   - Computer / Hostname
   - Executable Name & Full Executable Path
   - Execution Artifact Source (Prefetch / Amcache / ShimCache / BAM)
   - Matched Threat Rule / Heuristic Tag
   - Source CSV File
4. If no anomalous execution activity exists in the batch, output strictly: "No anomalous domain activity recorded."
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


def parse_execution_line_python(line: str) -> Optional[Dict[str, Any]]:
    """Parses executable path, timestamp, hostname, source CSV, and execution source from execution log rows."""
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
    source_csv = "PECmd_Output.csv"
    csv_match = re.search(r'(?:Source_CSV_File|Source File)[:=]\s*([a-zA-Z0-9_\-\.]+\.csv)', line_str, re.IGNORECASE)
    if csv_match:
        source_csv = csv_match.group(1).strip()

    # 4. Extract Executable Path / Name (Supports spaces in filenames like 'FTK IMAGER.EXE' and PECmd ExecutableName fields)
    exe_path = "N/A"
    field_exe_m = re.search(r'(?:FullPath|ExecutableName|ProgramName|Path)[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    if field_exe_m:
        cand_exe = field_exe_m.group(1).strip(' "\'\t')
        if cand_exe and cand_exe.lower() not in ("n/a", "na", "none", "null"):
            exe_path = cand_exe
    if exe_path == "N/A":
        path_match = re.search(r'([a-zA-Z]:\\[^|"\r\n]+?\.(?:exe|dll|bat|ps1|vbs|ashx|aspx|cmd|msi))', line_str, re.IGNORECASE)
        if path_match:
            exe_path = path_match.group(1).strip()
        else:
            bare_exe = re.search(r'\b([a-zA-Z0-9_\-\. ]{2,60}\.(?:exe|bat|ps1|vbs))\b', line_str, re.IGNORECASE)
            if bare_exe:
                exe_path = bare_exe.group(1).strip()

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S"),
        "computer": computer,
        "exe_path": exe_path,
        "source_csv": source_csv,
        "raw_line": line_str
    }


def pre_filter_execution_events(batch_text: str, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Filters execution logs against Knowledge.yaml binary/path heuristics and strictly enforces timeframe window."""
    EXECUTION_PATTERNS = [
        # Suspicious File Paths
        (r"c:\\users\\public\\", "🚨 [Suspicious Staging Path: C:\\Users\\Public]"),
        (r"c:\\programdata\\", "🚨 [Suspicious Staging Path: C:\\ProgramData]"),
        (r"appdata\\local\\temp\\", "🚨 [Temp Execution Path: AppData\\Local\\Temp]"),
        (r"c:\\perflogs\\", "🚨 [Suspicious Staging Path: C:\\PerfLogs]"),
        
        # LOLBAS & Download Cradles
        (r"certutil\.exe", "⚡ [LOLBAS: CertUtil Download/Decode]"),
        (r"bitsadmin\.exe", "⚡ [LOLBAS: BitsAdmin Transfer]"),
        (r"mshta\.exe", "⚡ [LOLBAS: Mshta Remote Script Execution]"),
        (r"regsvr32\.exe", "⚡ [LOLBAS: Regsvr32 Squiblydoo]"),
        (r"installutil\.exe", "⚡ [LOLBAS: InstallUtil CLM Bypass]"),
        (r"regasm\.exe", "⚡ [LOLBAS: RegAsm AppLocker Bypass]"),
        
        # Reconnaissance & AD Enum Tools
        (r"adfind\.exe", "🔎 [AD Recon: AdFind Execution]"),
        (r"bloodhound\.exe", "🔎 [AD Recon: BloodHound Execution]"),
        (r"sharphound\.exe", "🔎 [AD Recon: SharpHound Execution]"),
        (r"nltest\.exe", "🔎 [AD Recon: Nltest Execution]"),
        (r"nmap\.exe", "🔎 [Network Recon: Nmap Execution]"),
        
        # Exfiltration & Ransomware Utilities
        (r"vssadmin\.exe", "🚨 [Ransomware: VssAdmin Shadow Copy Deletion]"),
        (r"psexec\.exe", "🚨 [Lateral Movement: PsExec Execution]"),
        (r"psexesvc\.exe", "🚨 [Lateral Movement: PsExec Service Execution]"),
        (r"procdump\.exe", "🚨 [Credential Theft: ProcDump Execution]"),
        (r"rclone\.exe", "🚨 [Exfiltration Tool: Rclone Execution]"),
        (r"7z\.exe", "📦 [Compression Staging: 7-Zip Execution]"),
        (r"rar\.exe", "📦 [Compression Staging: WinRAR Execution]")
    ]

    start_time, end_time = extract_timeframe_window(case_context)
    dynamic_rules = extract_dynamic_rule_indicators(playbook_text, sigma_rules)

    parsed_events = []
    lines = batch_text.splitlines()

    for line in lines:
        parsed = parse_execution_line_python(line)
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
            for pat, tag in EXECUTION_PATTERNS:
                if re.search(pat, line_lower):
                    matched_rule = tag
                    break

        # Retain if within timeframe or matches program execution
        if not matched_rule:
            if any(kw in line_lower for kw in [".exe", "prefetch", "amcache", "shimcache", "bam"]):
                matched_rule = "⚙️ [Program Execution Trace]"
            elif start_time and end_time:
                matched_rule = "⚙️ [Binary Execution Activity]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"])

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Path: {ev['exe_path']} | "
        f"Rule: {ev['matched_rule']} | Source_CSV_File: {ev['source_csv']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_execution_agent(batch_text: str, map_llm, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Executes the ⚡ Execution Specialist Agent with timeframe and rule pre-filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_execution_events(
        batch_text=batch_text,
        case_context=case_context,
        playbook_text=playbook_text,
        sigma_rules=sigma_rules
    )
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE TIMEFRAME & INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EXECUTION_PROMPT | map_llm

    llm_out = str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    })).strip()

    # Ground Rule 2 Anti-Collapse Guard: preserve parsed execution rows if 3B model collapses
    if ("no anomalous domain activity" in llm_out.lower() or "**Executable Name:**" not in llm_out) and structured_events:
        fallback_blocks = []
        for line in structured_events.splitlines():
            m = re.match(
                r'^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]\s*Host:\s*([^|]+)\|\s*Path:\s*([^|]+)\|\s*Rule:\s*([^|]+)\|\s*Source_CSV_File:\s*([^|]+)',
                line.strip()
            )
            if m:
                ts_v, h_v, p_v, r_v, csv_v = [g.strip() for g in m.groups()]
                if p_v and p_v != "N/A":
                    fallback_blocks.append(
                        f"- **Timestamp:** {ts_v} UTC\n"
                        f"  - **Computer/Hostname:** {h_v}\n"
                        f"  - **Executable Name:** {p_v}\n"
                        f"  - **Matched Threat Rule:** {r_v}\n"
                        f"  - **Source CSV File:** {csv_v}"
                    )
        if fallback_blocks:
            return "\n\n".join(fallback_blocks)

    return llm_out
