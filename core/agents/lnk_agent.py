 # ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🔗 LNK & JumpLists Access Specialist Agent - Timeframe & Rule Corroboration Engine
# ==============================================================================
# core/agents/lnk_agent.py

import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from langchain_core.prompts import ChatPromptTemplate

LNK_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🔗 LNK & JumpLists Access Specialist Agent analyzing Windows shortcut files (.lnk) and JumpLists (AutomaticDestinations / CustomDestinations).
Your task is to analyze all pre-filtered shortcut and file access artifacts below, corroborating threat rules and reconstructing the full user document access trail.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED LNK & JUMPLIST EVIDENCE (IN-SCOPE TIMEFRAME):
{context}

CRITICAL FORENSIC REQUIREMENTS:
1. COMPLETE FILE ACCESS RECONSTRUCTION: Document ALL files, folders, UNC network shares, and documents accessed during the timeframe window. Do NOT omit files just because they seem benign (e.g. photos, text notes, internal documents).
2. THREAT CORROBORATION: Corroborate any access matching Sigma rules, YARA signatures, or Playbook indicators (e.g. staging directories, archives like .zip/.7z, scripts, sensitive network shares).
3. FOR EVERY ACCESS EVENT, OUTPUT EXACTLY THIS BLOCK FORMAT:

#### YYYY-MM-DD HH:MM:SS
**Computer:** <Hostname>
**User:** <Username or SYSTEM>
**TargetIDAbsolutePath:** <Full Target File/Folder Path>
**Exact Target File Path / Local Path / UNC Network Share:** <Target Path or UNC Share>
**Matched Rule:** <Matched Rule Tag or 📄 [User File Access / Interaction Trail]>
**Source CSV File:** <Source CSV filename>

4. Output EVERY individual access event sequentially. Do NOT collapse into empty host summary paragraphs or omit files!
5. If no shortcut/file activity exists in the evidence, output strictly: "No anomalous domain activity recorded."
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


def parse_lnk_line_python(line: str) -> Optional[Dict[str, Any]]:
    """Robust parser extracting target paths with spaces, timestamps, user accounts, and CSV sources."""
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

    # 2. Extract Hostname
    computer = "Unknown_Host"
    comp_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;|]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # 3. Extract Source CSV File
    source_csv = "N/A"
    csv_match = re.search(r'(?:Source_CSV_File|Source File)[:=]\s*([a-zA-Z0-9_\-\.]+\.csv)', line_str, re.IGNORECASE)
    if csv_match:
        source_csv = csv_match.group(1).strip()

    # 4. Extract Target Path (Prioritize TargetIDAbsolutePath, LocalPath+CommonPath, NetworkPath, Path, and Arguments)
    target_path = "N/A"
    tid_m = re.search(r'TargetIDAbsolutePath[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    local_m = re.search(r'LocalPath[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    common_m = re.search(r'CommonPath[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    net_m = re.search(r'NetworkPath[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)
    arg_m = re.search(r'(?:CommandLineArguments|Arguments)[:=]\s*([^|\r\n]+)', line_str, re.IGNORECASE)

    def _clean_p(val: str) -> str:
        v = val.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1].strip()
        v = re.sub(r'^(?:This PC|My Computer)[\\/]+', '', v, flags=re.IGNORECASE)
        return "" if v.lower() in ("", "n/a", "na", "none", "null") else v

    tid_val = _clean_p(tid_m.group(1)) if tid_m else ""
    local_val = _clean_p(local_m.group(1)) if local_m else ""
    common_val = _clean_p(common_m.group(1)) if common_m else ""
    net_val = _clean_p(net_m.group(1)) if net_m else ""
    arg_val = _clean_p(arg_m.group(1)) if arg_m else ""

    if local_val and common_val and common_val.lower() not in local_val.lower():
        target_path = local_val.rstrip('\\/') + '\\' + common_val.lstrip('\\/')
    elif local_val and (not tid_val or "@shell32.dll" in tid_val.lower()):
        target_path = local_val
    elif tid_val and (':' in tid_val or '\\' in tid_val) and not re.search(r'@shell32\.dll(?:\s|$)', tid_val, re.IGNORECASE):
        target_path = tid_val
    elif local_val:
        target_path = local_val
    elif net_val:
        target_path = net_val
    elif common_val:
        target_path = common_val
    else:
        field_path_match = re.search(
            r'(?:TargetPath|Target|Path)[:=]\s*([a-zA-Z]:\\[^|\r\n]+|\\\\[^|\r\n]+)',
            line_str,
            re.IGNORECASE
        )
        if field_path_match:
            cand_p = _clean_p(field_path_match.group(1))
            if "sourcefile" not in line_str[:field_path_match.start()][-15:].lower():
                target_path = cand_p
        elif tid_val:
            target_path = tid_val
        else:
            raw_path_match = re.search(r'([a-zA-Z]:\\(?:[^<>:"/\\|?*\r\n]+\\)*[^<>:"/\\|?*\r\n]+|\\\\[^<>:"/\\|?*\r\n]+\\(?:[^<>:"/\\|?*\r\n]+\\)*[^<>:"/\\|?*\r\n]+)', line_str)
            if raw_path_match:
                target_path = _clean_p(raw_path_match.group(1))

    if arg_val and target_path != "N/A":
        target_path = f"{target_path} {arg_val}"

    # 5. Extract User Account
    user = "N/A"
    user_match = re.search(r'(?:User|UserName|Account)[:=]\s*([^\s,;|]+)', line_str, re.IGNORECASE)
    if user_match:
        user = user_match.group(1).strip(' "\'\r\n')
    elif "users\\" in target_path.lower():
        u_match = re.search(r'users\\([^\\]+)', target_path, re.IGNORECASE)
        if u_match:
            user = u_match.group(1)

    return {
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S"),
        "computer": computer,
        "user": user,
        "target_path": target_path,
        "source_csv": source_csv,
        "raw_line": line_str
    }


def pre_filter_lnk_events(batch_text: str, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    STATIC_PATTERNS = [
        (r"\\\\", "🚨 [LNK Target: UNC Network Share Path Access]"),
        (r"\b[e-z]:\\", "🔗 [LNK Target: Removable / Secondary Volume Drive Access]"),
        (r"users\\public\\", "🚨 [LNK Target Staging: C:\\Users\\Public]"),
        (r"programdata\\", "🚨 [LNK Target Staging: C:\\ProgramData]"),
        (r"appdata\\local\\temp\\", "🚨 [LNK Target Staging: AppData\\Local\\Temp]"),
        (r"\.(?:zip|rar|7z|tar|gz|iso)\b", "📦 [LNK Target: Compressed Archive Staging Access]"),
        (r"\.(?:ps1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|exe|dll|scr|cpl)\b", "⚙️ [LNK Target: Executable / Script Execution Trail]"),
        (r"\.(?:txt|doc|docx|pdf|xls|xlsx|ppt|pptx|csv|rtf)\b", "📄 [LNK Target: Document Access Trail]"),
        (r"\.(?:jpg|jpeg|png|bmp|gif)\b", "🖼️ [LNK Target: Image / Graphic Access Trail]")
    ]

    dynamic_rules = extract_dynamic_rule_indicators(playbook_text, sigma_rules)
    start_time, end_time = extract_timeframe_window(case_context)

    parsed_events = []
    lines = batch_text.splitlines()

    for line in lines:
        parsed = parse_lnk_line_python(line)
        if not parsed:
            continue

        # Enforce strict timeframe boundary
        if start_time and end_time and parsed["dt_obj"]:
            if not (start_time <= parsed["dt_obj"] <= end_time):
                continue

        path_lower = parsed["target_path"].lower()
        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        # Check dynamic rules against target path and event line
        for keyword, rule_tag in dynamic_rules:
            if keyword in path_lower or keyword in line_lower:
                matched_rule = rule_tag
                break

        # Check static forensic patterns against target path
        if not matched_rule:
            for pat, tag in STATIC_PATTERNS:
                if re.search(pat, path_lower):
                    matched_rule = tag
                    break

        # Retain baseline file access (Never drop files)
        if not matched_rule:
            if parsed["target_path"] != "N/A":
                matched_rule = "📄 [User File Access / Interaction Trail]"
            else:
                matched_rule = "🔗 [Shortcut / JumpList Interaction]"

        parsed["matched_rule"] = matched_rule
        parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"])

    formatted_blocks = [
        f"[{ev['timestamp_str']}] Host: {ev['computer']} | User: {ev['user']} | "
        f"Target: {ev['target_path']} | Rule: {ev['matched_rule']} | "
        f"Source_CSV_File: {ev['source_csv']} | Raw_Event: {ev['raw_line']}"
        for ev in parsed_events
    ]

    return "\n".join(formatted_blocks)


def run_lnk_jumplist_agent(batch_text: str, map_llm, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_lnk_events(
        batch_text=batch_text,
        case_context=case_context,
        playbook_text=playbook_text,
        sigma_rules=sigma_rules
    )

    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE TIMEFRAME & INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = LNK_PROMPT | map_llm

    llm_out = str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    })).strip()

    # Ground Rule 2 Anti-Collapse Guard: If pre_filter_lnk_events extracted authentic LNK/JumpList events
    # but a lightweight 3B sub-agent collapsed to 'No anomalous domain activity recorded.' or omitted blocks,
    # append deterministic structured blocks so zero file-access artifacts are dropped.
    if "#### " not in llm_out or "no anomalous domain activity" in llm_out.lower():
        fallback_blocks = []
        for line in structured_events.splitlines():
            m = re.match(
                r'^\[(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\]\s*Host:\s*([^|]+)\|\s*User:\s*([^|]+)\|\s*Target:\s*([^|]+)\|\s*Rule:\s*([^|]+)\|\s*Source_CSV_File:\s*([^|]+)',
                line.strip()
            )
            if m:
                ts_v, h_v, u_v, tgt_v, rule_v, csv_v = [g.strip() for g in m.groups()]
                if tgt_v and tgt_v != "N/A":
                    fallback_blocks.append(
                        f"#### {ts_v}\n"
                        f"**Computer:** {h_v}\n"
                        f"**User:** {u_v}\n"
                        f"**TargetIDAbsolutePath:** {tgt_v}\n"
                        f"**Exact Target File Path / Local Path / UNC Network Share:** {tgt_v}\n"
                        f"**Matched Rule:** {rule_v}\n"
                        f"**Source CSV File:** {csv_v}"
                    )
        if fallback_blocks:
            return "\n\n".join(fallback_blocks)

    return llm_out
