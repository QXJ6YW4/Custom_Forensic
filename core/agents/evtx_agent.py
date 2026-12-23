# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# 🛡️ EVTX Security Specialist Agent - Timeframe & Event Corroboration Engine
# ==============================================================================
# core/agents/evtx_agent.py

import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from langchain_core.prompts import ChatPromptTemplate

EVTX_PROMPT = ChatPromptTemplate.from_template(r"""
You are the 🛡️ EVTX Security Specialist Agent acting as the primary Behavioral Analysis & Event Sorting Brain for Windows Event Logs.
Your task is to analyze all pre-filtered, chronologically sorted EVTX security events provided below and synthesize a high-confidence behavioral report.

{context_injection}
{playbook_text}
{sigma_rules}

PRE-FILTERED & CHRONOLOGICALLY SORTED EVTX EVIDENCE BATCH:
{context}

CRITICAL FORENSIC REQUIREMENT FOR LOGONS & SECURITY EVENTS:
- For Event ID 4624 (Successful Logon) & 4625 (Failed Logon, Channel: Security) ONLY: You MUST extract the target username strictly from the `PayloadData1` column (which contains `Target: DOMAIN\Username` or `Target: \Username` or `TargetUserName: <user>`). The `UserName` column only contains the caller/subject machine account (often `-\-` or `WIN-XXX$`). NEVER output machine accounts or `-\-` as the target user!
- For Event ID 4720 (User Account Created) & 4732 (Member Added to Local Group): The `UserName` column contains the TARGET username that was created or added. The `PayloadData1` (or `PayLoad1`) column contains the CREATOR / ACTOR username who performed the action. Output both: e.g., "Target: Admin (Created By: Administrator)".
- For ALL OTHER Event IDs like Security Group Creation & Enumeration (EID 4731 / 4799), Logon Group Token & SID Assignment (EID 4627), Administrative Privileges (EID 4672), Service Installation (EID 7045), or Process Creation (EID 4688): You MUST look at the `UserName` / `User Name` column! NEVER extract users from `PayloadData1` for these events because `PayloadData1` contains security group names (e.g. Builtin\Remote Desktop Users, DnsAdmins), SIDs (e.g. S-1-5-18), or logon tokens (INTERACTIVE), which are NOT human user accounts!
- For Event ID 4672 (Special Privileges Assigned / Administrative Logon): When UserName contains a computer machine account (e.g. ending in '$' like 'CITADEL-DC01$' or 'WIN-E0PO207ERMD$') or LocalSystem (S-1-5-18), this is automated operating system background activity: classify the user strictly as 'SYSTEM'. NEVER strip machine accounts into phantom usernames (e.g. NEVER convert 'CITADEL-DC01$' into 'CITADEL' or 'WIN-XXX$' into 'WIN-'). Human administrative logons (e.g. 'Administrator') retain their actual username.
- STRICT PROHIBITION ON USERNAME FRAGMENTS & DOMAIN NAMES: NEVER treat domain names or hostnames (`CITADEL`, `C137`, `WORKGROUP`), truncated fragments (`Admi`, `WIN-`, `DESKTOP-S`), or SIDs as user accounts.

CRITICAL OUTPUT REQUIREMENTS:
1. At the top of your output, explicitly list:
   - **INCIDENT TIMEFRAME WINDOW:** `YYYY-MM-DD HH:MM:SS` to `YYYY-MM-DD HH:MM:SS`
   - **COMPROMISED HOSTNAMES & USERS:** Target hostnames and suspect usernames identified (extracted from `PayloadData1` for 4624/4625, and `UserName` for other events).
   - **INITIAL COMPROMISE SEQUENCE:** Brief step-by-step summary of suspicious activity.
2. For EVERY event in the detailed output, output EXACTLY this block format:

#### Event <N>:
**Timestamp:** YYYY-MM-DD HH:MM:SS
**Computer/Hostname:** <Hostname>
**Event ID & Description:** <EventID> - <Description>
**Target User / Subject User:** <TargetUserName from PayloadData1 for 4624/4625; UserName for other Event IDs>
**Source IP / Process Path:** <Source IP or N/A>
**Matched Threat Rule/Playbook Heuristic:** <Matched Rule Tag>

3. Do NOT omit events or compress them into vague summary bullets. Detail every significant authentication, account creation, privilege assignment, and service installation event.
4. If no anomalous events exist in the batch, output strictly: "No anomalous domain activity recorded."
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


def parse_evtx_line_python(line: str) -> Optional[Dict[str, Any]]:
    """Extracts structured fields from an EVTX log row using Python regex."""
    line_str = line.strip()
    if not line_str or len(line_str) < 5:
        return None

    # 1. Extract Event ID (supports JSON quoted keys like "EventId": 4672 or EvtxECmd CSV)
    eid_match = re.search(r'["\']?(?:EventID|Event ID|EID|EventCode)["\']?[:=]?\s*["\']?(\d+)\b', line_str, re.IGNORECASE)
    event_id = int(eid_match.group(1)) if eid_match else None

    if event_id is None:
        parts = line_str.split(',')
        if len(parts) >= 3:
            for part in parts[1:4]:
                part_clean = part.strip().strip('"')
                if part_clean.isdigit() and len(part_clean) <= 5:
                    event_id = int(part_clean)
                    break

    # 2. Extract Timestamp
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

    # 3. Extract Computer Hostname (supports JSON quoted keys)
    computer = "Unknown_Host"
    comp_match = re.search(r'["\']?(?:Computer|Host|Machine|ComputerName)["\']?[:=]\s*["\']?([^\s,;"]+)', line_str, re.IGNORECASE)
    if comp_match:
        val_c = comp_match.group(1).strip(' "\'\r\n')
        if len(val_c) > 1 and not val_c.isdigit() and not any(val_c.lower().endswith(ext) for ext in ['.csv', '.txt', '.exe']):
            computer = val_c

    # 4. Extract Target and Creator Usernames via authoritative rules
    from core.utils import extract_evtx_account_roles, extract_best_username, clean_username_candidate
    roles = extract_evtx_account_roles(line_str, event_id=event_id)
    user = roles.get("primary_user", "SYSTEM")
    creator_user = roles.get("creator_user", "N/A")
    if user == "N/A" or user.endswith('$') or not clean_username_candidate(user):
        user = extract_best_username(line_str)
        if user == "N/A" or user.endswith('$') or not clean_username_candidate(user):
            user = "SYSTEM" if ("system" in line_str.lower() or "nt authority" in line_str.lower() or event_id == 4672) else "N/A"

    # 5. Extract Source IP Address & Remote Workstation (supports 'RemoteHost: host (1.2.3.4)', 'RemoteHost: kali (-)', 'Address: 10.x.x.x')
    ip_addr = "N/A"
    rh_match = re.search(r'["\']?(?:RemoteHost|IpAddress|SourceIp|SourceNetworkAddress|Address)["\']?[:=]\s*["\']?([^|,"\r\n]+)', line_str, re.IGNORECASE)
    if rh_match:
        rh_val = rh_match.group(1).strip()
        ipv4_m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', rh_val)
        host_paren_m = re.match(r'^([a-zA-Z0-9_\-\.]+)\s*\(([^)]+)\)', rh_val)
        if ipv4_m and host_paren_m:
            w_name = host_paren_m.group(1).strip()
            ip_addr = f"{ipv4_m.group(1)} ({w_name})" if w_name and w_name != "-" else ipv4_m.group(1)
        elif ipv4_m:
            ip_addr = ipv4_m.group(1)
        elif host_paren_m and host_paren_m.group(1).strip() not in ("-", "N/A", ""):
            ip_addr = host_paren_m.group(1).strip()

    # 5b. Extract Channel for channel-scoped Event ID disambiguation (e.g. Security 1102 vs RDPClient 1102)
    channel = "Unknown"
    ch_m = re.search(r'["\']?Channel["\']?[:=]\s*["\']?([^|,;"\r\n]+)', line_str, re.IGNORECASE)
    if ch_m:
        channel = ch_m.group(1).strip()

    # 6. Extract Failure Code for EID 4625
    failure_code = None
    fc_match = re.search(r'["\']?(?:Failure_Code|FailureCode|Status|SubStatus)?["\']?[:=]?\s*["\']?(C0000064|C000006A|C0000234)', line_str, re.IGNORECASE)
    if fc_match:
        failure_code = fc_match.group(1).upper()

    return {
        "event_id": event_id,
        "channel": channel,
        "dt_obj": dt_obj,
        "timestamp_str": dt_obj.strftime("%Y-%m-%d %H:%M:%S"),
        "computer": computer,
        "user": user,
        "creator_user": creator_user,
        "ip_addr": ip_addr,
        "failure_code": failure_code,
        "raw_line": line_str
    }


def pre_filter_evtx_events(batch_text: str, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """
    Python Deterministic Pre-Filtering Engine.
    Filters raw lines against Knowledge.yaml Event IDs, correlates threats, and strictly enforces timeframe window.
    """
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

    start_time, end_time = extract_timeframe_window(case_context)
    dynamic_rules = extract_dynamic_rule_indicators(playbook_text, sigma_rules)

    parsed_events = []
    lines = batch_text.splitlines()

    for line in lines:
        parsed = parse_evtx_line_python(line)
        if not parsed:
            continue

        # Strict timeframe enforcement
        if start_time and end_time and parsed["dt_obj"]:
            if not (start_time <= parsed["dt_obj"] <= end_time):
                continue

        eid = parsed["event_id"]
        line_lower = parsed["raw_line"].lower()
        matched_rule = None

        # Check dynamic rules from Sigma and Playbooks first
        for keyword, rule_tag in dynamic_rules:
            if keyword in line_lower:
                matched_rule = rule_tag
                break

        # Check static critical EIDs with strict Channel disambiguation (per Knowledge.yaml Section 9)
        ch_lower = str(parsed.get("channel", "")).lower()
        if not matched_rule and eid == 1102:
            if "terminalservices" in ch_lower or "rdpclient" in line_lower or "multi-transport connection" in line_lower:
                matched_rule = "🔄 [Outbound RDP Multi-Transport Lateral Movement]"
            elif ch_lower == "security" or "audit log was cleared" in line_lower:
                matched_rule = "🚨 [Security Log Cleared]"
            else:
                matched_rule = "📋 [Event EID 1102]"
        elif not matched_rule and eid == 104:
            if "timezonebias" in line_lower or "timezone bias" in line_lower:
                matched_rule = "🕒 [RDP Client Timezone Offset Telemetry]"
            elif "cleared" in line_lower:
                matched_rule = "🚨 [System Log Cleared]"
            else:
                matched_rule = "📋 [Event EID 104]"
        elif not matched_rule and eid == 1024 and ("rdp" in line_lower or "terminalservices" in ch_lower):
            matched_rule = "🔄 [Outbound RDP Lateral Movement Connection Attempt]"
        elif not matched_rule and eid in CRITICAL_EVTX_EIDS:
            matched_rule = CRITICAL_EVTX_EIDS[eid]
            if eid == 4625 and parsed["failure_code"]:
                matched_rule += f" (Failure Code: {parsed['failure_code']})"
        elif not matched_rule and any(kw in line_lower for kw in ["psexec", "mimikatz", "procdump", "reg save", "downloadstring", "-encodedcommand", "vssadmin"]):
            matched_rule = "🚨 [Threat Keyword Match]"

        # Retain if within timeframe or matches rule
        if not matched_rule and (start_time and end_time):
            matched_rule = f"📋 [Security Event EID {eid or 'N/A'}]"

        if matched_rule:
            parsed["matched_rule"] = matched_rule
            parsed_events.append(parsed)

    if not parsed_events:
        return "No anomalous domain activity recorded."

    parsed_events.sort(key=lambda x: x["dt_obj"])

    # Prioritize high-risk events with fair multi-day temporal distribution
    if len(parsed_events) > 120:
        from core.rule_indexer import extract_playbook_indicators
        pb_eids = set((extract_playbook_indicators() or {}).get("event_ids", set()))
        high_priority = [
            e for e in parsed_events 
            if str(e.get("event_id")) in pb_eids 
            or "Threat" in str(e.get("matched_rule")) 
            or "Failed" in str(e.get("matched_rule"))
        ]
        general_events = [e for e in parsed_events if e not in high_priority]
        
        from collections import defaultdict
        events_by_date = defaultdict(list)
        for e in high_priority + general_events:
            dt_key = e["timestamp_str"][:10]
            events_by_date[dt_key].append(e)
            
        selected_events = []
        num_dates = len(events_by_date)
        per_date_quota = max(20, 120 // max(1, num_dates))
        for dt_key in sorted(events_by_date.keys()):
            selected_events.extend(events_by_date[dt_key][:per_date_quota])
            
        parsed_events = selected_events[:150]
        parsed_events.sort(key=lambda x: x["dt_obj"])

    formatted_blocks = []
    for ev in parsed_events:
        u_info = ev['user']
        if ev.get('creator_user') and ev['creator_user'] != 'N/A' and ev.get('event_id') in [4720, 4732, 4728]:
            u_info = f"{ev['user']} (Created/Added by: {ev['creator_user']})"
        formatted_blocks.append(
            f"[{ev['timestamp_str']}] Host: {ev['computer']} | User: {u_info} | IP: {ev['ip_addr']} | "
            f"Rule: {ev['matched_rule']} | Event: {ev['raw_line'][:1000]}"
        )

    return "\n".join(formatted_blocks)


def run_evtx_agent(batch_text: str, map_llm, case_context: str = "", playbook_text: str = "", sigma_rules: str = "") -> str:
    """Executes the 🛡️ EVTX Security Specialist Agent with timeframe and rule pre-filtering."""
    if not batch_text or len(batch_text.strip()) < 10:
        return "No anomalous domain activity recorded."

    structured_events = pre_filter_evtx_events(
        batch_text=batch_text,
        case_context=case_context,
        playbook_text=playbook_text,
        sigma_rules=sigma_rules
    )
    if structured_events == "No anomalous domain activity recorded.":
        return "No anomalous domain activity recorded."

    context_injection = f"CRITICAL CASE TIMEFRAME & INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EVTX_PROMPT | map_llm

    return str(chain.invoke({
        "context": structured_events,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
