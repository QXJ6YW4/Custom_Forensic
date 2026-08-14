# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# ⚡ Execution & Program Activity Specialist Agent - Hybrid Pre-Filtering Engine
# ==============================================================================
# core/agents/execution_agent.py

import re
from datetime import datetime
from langchain_core.prompts import ChatPromptTemplate

EXECUTION_PROMPT = ChatPromptTemplate.from_template(r"""
You are the ⚡ Execution & Program Activity Specialist Agent analyzing process execution evidence (Prefetch, Amcache, ShimCache, BAM, Sysmon EID 1).
Your task is to analyze the pre-filtered, chronologically sorted execution artifacts below and synthesize a high-confidence execution summary.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED EXECUTION EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. Identify all executed binaries, LOLBAS abuse, staging tools, and command-line arguments.
2. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS`)
   - Computer / Hostname
   - Executable Name & Full Executable Path
   - Execution Artifact Source (Prefetch / Amcache / ShimCache / BAM)
   - Matched Threat Rule / Heuristic Tag
3. If no anomalous execution activity exists in the batch, output strictly: "No anomalous domain activity recorded."
""")


def parse_execution_line_python(line: str) -> dict:
    """Parses executable path, timestamp, hostname, and execution source from execution log rows."""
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

    # 2. Extract Computer Hostname
    computer = "Unknown_Host"
    comp_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # 3. Extract Executable Path / Name
    exe_path = "N/A"
    path_match = re.search(r'([a-zA-Z]:\\[^\s,;"]+\.(?:exe|dll|bat|ps1|vbs|ashx|aspx))', line_str, re.IGNORECASE)
    if path_match:
        exe_path = path_match.group(1)

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S") if dt_obj else "1970-01-01 00:00:00",
        "computer": computer,
        "exe_path": exe_path,
        "raw_line": line_str
    }


def pre_filter_execution_events(batch_text: str) -> str:
    """Filters execution logs against Knowledge.yaml binary/path heuristics and sorts chronologically."""
    # Knowledge.yaml Execution & LOLBAS Threat Patterns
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

    parsed_events = []
    lines = batch_text.split("\n")

    for line in lines:
        parsed = parse_execution_line_python(line)
        if not parsed:
            continue

        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        for pat, tag in EXECUTION_PATTERNS:
            if re.search(pat, line_lower):
                matched_rule = tag
                break

        # Fallback: Capture any executable line from BAM / Prefetch / Amcache
        if not matched_rule and any(kw in line_lower for kw in [".exe", "prefetch", "amcache", "shimcache", "bam"]):
            matched_rule = "⚙️ [Program Execution Trace]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    # Sort events chronologically in Python
    parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | Path: {ev['exe_path']} | "
        f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:250]}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_execution_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Executes the ⚡ Execution Specialist Agent with Python Pre-Filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_execution_events(batch_text)
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EXECUTION_PROMPT | map_llm
    
    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
