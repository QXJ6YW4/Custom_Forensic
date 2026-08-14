# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🛡️ EVTX Security Specialist Agent - Hybrid Pre-Filtering & Analysis Engine
# ==============================================================================
# core/agents/evtx_agent.py

import re
from datetime import datetime
from langchain_core.prompts import ChatPromptTemplate

EVTX_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🛡️ EVTX Security Specialist Agent acting as the primary Behavioral Analysis & Event Sorting Brain for Windows Event Logs.
Your task is to analyze the pre-filtered, chronologically sorted EVTX security events provided below and synthesize a high-confidence behavioral report.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED EVTX EVIDENCE BATCH:
{context}

CRITICAL OUTPUT REQUIREMENTS:
1. At the top of your output, explicitly list:
   - **INCIDENT TIMEFRAME WINDOW:** `YYYY-MM-DD HH:MM:SS` to `YYYY-MM-DD HH:MM:SS`
   - **COMPROMISED HOSTNAMES & USERS:** Target hostnames and suspect usernames identified.
   - **INITIAL COMPROMISE SEQUENCE:** Brief step-by-step summary of suspicious activity.
2. For EVERY event in the detailed output, include:
   - Exact Timestamp (`YYYY-MM-DD HH:MM:SS`)
   - Computer / Hostname
   - Event ID & Description
   - Target User / Subject User
   - Source IP / Process Path (if available)
   - Matched Threat Rule / Playbook Heuristic
3. If no anomalous events exist in the batch, output strictly: "No anomalous domain activity recorded."
""")


def parse_evtx_line_python(line: str) -> dict:
    """Extracts structured fields from an EVTX log row using Python regex."""
    line_str = line.strip()
    if not line_str or len(line_str) < 5:
        return None

    # 1. Extract Event ID
    eid_match = re.search(r'(?:EventID|Event ID|EID|EventCode)[:=]?\s*["\']?(\d+)\b', line_str, re.IGNORECASE)
    event_id = int(eid_match.group(1)) if eid_match else None

    # Fallback: Check EvtxECmd CSV column positions
    if event_id is None:
        parts = line_str.split(',')
        if len(parts) >= 3:
            for part in parts[1:4]:
                part_clean = part.strip().strip('"')
                if part_clean.isdigit() and len(part_clean) <= 5:
                    event_id = int(part_clean)
                    break

    # 2. Extract Timestamp (ISO or standard format)
    dt_obj = None
    ts_match = re.search(r'\b(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b', line_str)
    if ts_match:
        ts_str = ts_match.group(1).replace('T', ' ')
        try:
            dt_obj = datetime.strptime(ts_str.split('.')[0], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            dt_obj = None

    # 3. Extract Computer Hostname
    computer = "Unknown_Host"
    comp_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # 4. Extract Target Username
    user = "N/A"
    user_match = re.search(r'(?:TargetUserName|SubjectUserName|UserName|Target|User)[:=]\s*["\']?([^\s,"\|\'\:\r\n;]+)', line_str, re.IGNORECASE)
    if user_match:
        val_u = user_match.group(1).strip(' "\'\r\n')
        if len(val_u) > 1 and '$' not in val_u and val_u.lower() not in ['system', 'local service', 'network service', 'n/a', 'target', 'user']:
            user = val_u

    # 5. Extract Source IP Address
    ip_addr = "N/A"
    ip_match = re.search(r'(?:IpAddress|SourceIp|RemoteHost|Ip)[:=]\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', line_str, re.IGNORECASE)
    if ip_match:
        ip_addr = ip_match.group(1).strip()

    # 6. Extract Failure Code for EID 4625
    failure_code = None
    fc_match = re.search(r'(C0000064|C000006A|C0000234)', line_str, re.IGNORECASE)
    if fc_match:
        failure_code = fc_match.group(1).upper()

    return {
        "event_id": event_id,
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S") if dt_obj else "1970-01-01 00:00:00",
        "computer": computer,
        "user": user,
        "ip_addr": ip_addr,
        "failure_code": failure_code,
        "raw_line": line_str
    }


def pre_filter_evtx_events(batch_text: str) -> str:
    """
    Python Deterministic Pre-Filtering Engine.
    Filters raw lines against Knowledge.yaml Event IDs, correlates threats, and sorts chronologically.
    """
    # High-Priority Security Event IDs defined in Knowledge.yaml
    CRITICAL_EVTX_EIDS = {
        1102: "🚨 [Security Log Cleared]",
        104:  "🚨 [System Log Cleared]",
        4625: "⚠️ [Failed Logon]",
        4624: "✅ [Successful Logon]",
        4672: "🔑 [Special Privileges Assigned]",
        4720: "👤 [User Account Created]",
        4722: "👤 [User Account Enabled]",
        4724: "🔑 [Password Reset Attempt]",
        4728: "🛡️ [Added to Global Admin Group]",
        4732: "🛡️ [Added to Local Admin Group]",
        4756: "🛡️ [Added to Universal Group]",
        7045: "⚡ [New Service Installed]",
        4697: "⚡ [Service Installed - Security]",
        4688: "⚙️ [Process Creation]",
        4104: "📜 [PowerShell Script Block]",
        4103: "📜 [PowerShell Pipeline Execution]",
        5861: "📌 [WMI Event Consumer Created]",
        4648: "🔄 [Logon with Explicit Credentials]"
    }

    parsed_events = []
    lines = batch_text.split("\n")

    for line in lines:
        parsed = parse_evtx_line_python(line)
        if not parsed:
            continue

        eid = parsed["event_id"]
        line_lower = parsed["raw_line"].lower()

        # Check if line matches Knowledge.yaml EIDs or high-risk threat keywords
        matched_rule = None
        if eid in CRITICAL_EVTX_EIDS:
            matched_rule = CRITICAL_EVTX_EIDS[eid]
            if eid == 4625 and parsed["failure_code"]:
                matched_rule += f" (Failure Code: {parsed['failure_code']})"
        elif any(kw in line_lower for kw in ["psexec", "mimikatz", "procdump", "reg save", "downloadstring", "-encodedcommand", "vssadmin"]):
            matched_rule = "🚨 [Threat Keyword Match]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    # Sort events strictly by timestamp using Python
    parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    # Prioritize high-risk events (Failed logons, log clearing, admin logons, threat hits) over generic background logons
    if len(parsed_events) > 60:
        high_priority = [e for e in parsed_events if e.get("event_id") in [1102, 104, 4625, 4672, 4720, 4732, 7045, 4688, 4104, 5861] or "Threat" in str(e.get("matched_rule")) or "Failed" in str(e.get("matched_rule"))]
        general_events = [e for e in parsed_events if e not in high_priority]
        parsed_events = (high_priority + general_events)[:60]
        parsed_events.sort(key=lambda x: x["dt_obj"] if x["dt_obj"] else datetime.min)

    # Format structured block for LLM prompt
    formatted_blocks = []
    for ev in parsed_events:
        formatted_blocks.append(
            f"[{ev['timestamp_str']}] Host: {ev['computer']} | User: {ev['user']} | IP: {ev['ip_addr']} | "
            f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:250]}"
        )

    return "\n".join(formatted_blocks)


def run_evtx_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Executes the 🛡️ EVTX Security Specialist Agent with Python Pre-Filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    # Step 1: Execute Python Pre-Filtering and Exact Timestamp Sorting
    structured_events = pre_filter_evtx_events(batch_text)
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    # Step 2: Invoke LLM on Structured, Chronological Findings
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EVTX_PROMPT | map_llm
    
    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
