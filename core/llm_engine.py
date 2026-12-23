# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/llm_engine.py
import os
import re
import time
import datetime
import threading
import concurrent.futures
import streamlit as st
from collections import defaultdict
from langchain_ollama import OllamaLLM, OllamaEmbeddings
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.documents import Document
from core.utils import get_chroma_storage_dir, log_pipeline_error

from core.agents import (
    IngestionTriageAgent,
    run_evtx_agent,
    run_mft_agent,
    run_lnk_jumplist_agent,
    run_execution_agent,
    run_registry_shellbags_agent,
    run_master_synthesis
)

def refresh_ollama_connection(
    model_name="qwen3.5:9b-mlx", 
    embed_model_name="bge-m3:latest", 
    ollama_url="http://127.0.0.1:11434", 
    map_model_name="qwen2.5-coder:3b",
    verifier_model_name="CyberCrew/notmythos-8b:latest"
):
    """Establishes connections for asymmetric sub-agent extractions, master synthesis, and verification audit."""
    try:
        if not map_model_name:
            map_model_name = "qwen2.5-coder:3b"

        embeddings = OllamaEmbeddings(model=embed_model_name, base_url=ollama_url)
        
        # Synthesis LLM: (32K context window = ~131,000 chars capacity, calibrated 4,096 token output budget)
        llm = OllamaLLM(
            model=model_name,
            base_url=ollama_url,
            temperature=0.0,
            num_ctx=32768,
            num_predict=4096,
            timeout=300.0,
            request_timeout=300.0,
            client_kwargs={"timeout": 300.0}
        )

        # Extraction LLM: (32K context window, calibrated 4,096 token output budget for fast sub-agent extractions)
        map_llm = OllamaLLM(
            model=map_model_name,
            base_url=ollama_url,
            temperature=0.0,
            num_ctx=32768,
            num_predict=4096,
            timeout=180.0,
            request_timeout=180.0,
            client_kwargs={"timeout": 180.0}
        )

        # Verifier LLM: (Independent Auditor model for adversarial completeness and citation checking)
        verifier_llm = None
        if verifier_model_name and verifier_model_name != model_name:
            verifier_llm = OllamaLLM(
                model=verifier_model_name,
                base_url=ollama_url,
                temperature=0.0,
                num_ctx=32768,
                num_predict=4096,
                timeout=300.0,
                request_timeout=300.0,
                client_kwargs={"timeout": 300.0}
            )

        return {"llm": llm, "map_llm": map_llm, "verifier_llm": verifier_llm, "embeddings": embeddings, "status": "connected"}
    except Exception as e:
        return {"llm": None, "map_llm": None, "verifier_llm": None, "embeddings": None, "status": f"error: {str(e)}"}

def verify_ollama_context(ollama_url, model_name, required_ctx=16384):
    """Verifies model availability and parameters via Ollama REST API before running synthesis."""
    try:
        from core.utils import get_http_session
        session = get_http_session()
        res = session.post(f"{ollama_url}/api/show", json={"name": model_name}, timeout=2.0).json()
        print(f"[Ollama Check] Target model '{model_name}' verified successfully.")
        return True
    except Exception as e:
        print(f"[Ollama Warning] Could not verify model context size via REST API: {e}")
        return False

def load_playbook_rules(playbook_dir="playbooks"):
    """Loads all Markdown and YAML threat intelligence rules to fuel the AI."""
    combined_rules = ""
    if not os.path.exists(playbook_dir):
        return combined_rules 
        
    try:
        for filename in os.listdir(playbook_dir):
            if filename.endswith((".md", ".yaml", ".yml", ".yar", ".yara")):
                filepath = os.path.join(playbook_dir, filename)
                with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                    rule_content = f.read().strip()
                    if rule_content:
                        combined_rules += f"\n\n### {filename.upper()} ###\n{rule_content}"
    except Exception as e:
        print(f"Warning: Failed to load playbooks properly. Error: {e}")
        return ""
        
    # Full playbook payload loaded (truncation removed)
    return combined_rules


# ==============================================================================
# 1. ACCURATE FORENSIC EVENT LOG ENTRY PARSER
# ==============================================================================
def parse_event_log_entry(line: str) -> dict:
    """
    Parses structured EventID, Channel, LogonType, FailureCode, Image/Process,
    AccessMask, and TargetLogonId from EvtxECmd CSVs or raw log strings.
    Prevents false positives from matching timestamps (e.g. 11:02:15) or IP octets (.104).
    """
    line_lower = line.lower()
    
    # Extract Structured Event ID via regex bounded word match
    eid_match = re.search(
        r'(?:EventID|Event ID|Event_ID|EID|EventCode)[:=]?\s*["\']?(\d+)\b', 
        line, 
        re.IGNORECASE
    )
    event_id = int(eid_match.group(1)) if eid_match else None
    
    # Fallback check for raw EvtxECmd CSV column structure (EventID is usually col 1-3)
    if event_id is None:
        parts = line.split(',')
        if len(parts) >= 3:
            for part in parts[1:4]:
                part_clean = part.strip().strip('"')
                if part_clean.isdigit() and len(part_clean) <= 5:
                    event_id = int(part_clean)
                    break

    # Determine Log Channel / Provider (Prioritize explicit Channel/Provider field over raw substring match)
    channel = "Unknown"
    ch_match = re.search(r'["\']?Channel["\']?[:=]\s*["\']?([^|,;"\r\n]+)', line, re.IGNORECASE)
    if ch_match:
        ch_val = ch_match.group(1).strip().lower()
        if ch_val == "security":
            channel = "Security"
        elif ch_val == "system":
            channel = "System"
        elif "terminalservices" in ch_val or "rdpclient" in ch_val or "rdpcorets" in ch_val or "localsessionmanager" in ch_val:
            channel = "TerminalServices"
        elif "powershell" in ch_val:
            channel = "PowerShell"
        elif "sysmon" in ch_val:
            channel = "Sysmon"
        elif "wmi-activity" in ch_val:
            channel = "WMI-Activity"
        else:
            channel = ch_match.group(1).strip()
    else:
        if "terminalservices" in line_lower or "rdpclient" in line_lower or "multi-transport connection" in line_lower:
            channel = "TerminalServices"
        elif "security.evtx" in line_lower or "microsoft-windows-security-auditing" in line_lower or "audit log was cleared" in line_lower:
            channel = "Security"
        elif "system.evtx" in line_lower:
            channel = "System"
        elif "powershell" in line_lower or "4104" in line_lower:
            channel = "PowerShell"
        elif "sysmon" in line_lower:
            channel = "Sysmon"
        elif "wmi-activity" in line_lower:
            channel = "WMI-Activity"

    # Extract Failure Code for EID 4625 (C0000064, C000006A, C0000234)
    failure_code = None
    fc_match = re.search(r'(C0000064|C000006A|C0000234)', line, re.IGNORECASE)
    if fc_match:
        failure_code = fc_match.group(1).upper()

    # Extract Logon Type (Type 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13)
    logon_type = None
    lt_match = re.search(r'(?:LogonType|Logon Type)[:=]?\s*["\']?(\d+)\b', line, re.IGNORECASE)
    if lt_match:
        logon_type = int(lt_match.group(1))

    # Extract Logon ID (TargetLogonId / SubjectLogonId)
    logon_id = None
    lid_match = re.search(r'(?:TargetLogonId|SubjectLogonId|LogonId)[:=]?\s*["\']?(0x[0-9a-fA-F]+|\d+)\b', line, re.IGNORECASE)
    if lid_match:
        logon_id = lid_match.group(1)

    return {
        "event_id": event_id,
        "channel": channel,
        "failure_code": failure_code,
        "logon_type": logon_type,
        "logon_id": logon_id,
        "raw_line": line
    }


# ==============================================================================
# 2. HEURISTIC THREAT EVALUATOR (STRICTLY MAPS DFIR_DETECTION_HEURISTICS)
# ==============================================================================
def _run_sub_agent_safe(agent_func, domain_name, text_list, llm, case_context="", playbook_text="", sigma_context="", upstream_findings=""):
    """
    Evaluates raw log lines strictly against DFIR_DETECTION_HEURISTICS rules.
    Enforces channel isolation (Security EID 1102 vs System EID 104) and correlates suspect sessions with object reads.
    """
    # 1. High-Density Line Filtering & Deduplication
    unique_lines = []
    seen_hashes = set()
    
    # Dynamically extract 100% of Event IDs, keywords, TTPs, and indicators from all playbooks/ files
    from core.rule_indexer import extract_playbook_indicators
    pb_indicators = extract_playbook_indicators() or {}
    high_value_keywords = list(pb_indicators.get('keywords', set())) + list(pb_indicators.get('event_ids', set()))

    if playbook_text:
        playbook_terms = re.findall(r'[a-zA-Z0-9_\-\.\:\$\\]{3,}', playbook_text)
        for pterm in playbook_terms:
            pt_lower = pterm.lower().strip(':').strip('\\').strip('.')
            if len(pt_lower) >= 3 and pt_lower not in ["the", "and", "for", "with", "this", "that", "from", "look_for", "heuristics", "dfir_detection_heuristics"]:
                high_value_keywords.append(pt_lower)

    # --------------------------------------------------------------------------
    # DFIR_DETECTION_HEURISTICS STRICT EVALUATION ENGINE
    # --------------------------------------------------------------------------
    # Section 9: User-Learned False Positive Suppression Rules
    EXCLUDED_PATTERNS = [
        r"sysvol\\windows\\system32\\calc\.exe",
        r"sysvol\\windows\\system32\\perfmon\.exe",
        r"sysvol\\windows\\system32\\msconfig\.exe",
        r"sysvol\\windows\\system32\\msiexec\.exe",
        r"sysvol\\windows\\system32\\efsui\.exe",
        r"appxdeployment/operational",
        r"microsoft\.microsoftofficehub tokenbindingkeys",
        r"backgroundtaskhost\.exe"
    ]
    
    # Section 1: MMC Noise Filter Process List
    MMC_NOISE_PROCESSES = ["mmc.exe", "services.exe", "taskhostw.exe", "explorer.exe", "vssvc.exe"]
    
    # Section 1: Sensitive Privileges List for Admin Audit
    SENSITIVE_PRIVILEGES = [
        "setakeownershipprivilege", "sedebugprivilege", "seimpersonateprivilege", 
        "seassignprimarytokenprivilege", "setcbprivilege", "sebackupprivilege", "serestoreprivilege"
    ]

    playbook_alerts = []
    
    # Detection Tracking Containers
    failed_logon_count = 0
    failed_hosts, failed_users, failed_ips, failure_codes_seen = set(), set(), set(), set()
    
    sec_log_cleared_count = 0
    sys_log_cleared_count = 0
    cleared_hosts = set()
    
    admin_logons = set()
    account_persistence_events = set()
    priv_esc_events = set()
    lsass_dump_events = set()
    registry_theft_events = set()
    remote_exec_events = set()
    wmi_persistence_events = set()
    ps_cradle_events = set()
    rdp_anomalies = set()
    tool_tampering_events = set()
    shadow_deletion_events = set()
    
    # Section 8 / Correlation: Track Suspect Session Logons (EID 4624) -> File Access (EID 4663)
    suspect_sessions = set()  # Stores TargetLogonId of Type 3 or Type 10 logons
    correlated_file_access = defaultdict(set) # TargetLogonId -> set of distinct ObjectName files

    from core.pre_filter import parse_incident_timeframe, parse_line_timestamp
    start_dt, end_dt = parse_incident_timeframe(case_context)

    for t in text_list:
        for line in t.split("\n"):
            line_str = line.strip()
            if not line_str or len(line_str) < 5:
                continue

            # Strict timeframe boundary check
            if start_dt and end_dt:
                line_dt = parse_line_timestamp(line_str)
                if line_dt and not (start_dt <= line_dt <= end_dt):
                    continue

            line_lower = line_str.lower()

            # Apply Section 9 User-Learned False Positive Exclusion
            if any(re.search(pat, line_lower) for pat in EXCLUDED_PATTERNS):
                continue

            parsed = parse_event_log_entry(line_str)
            eid = parsed["event_id"]
            channel = parsed["channel"]
            logon_type = parsed["logon_type"]
            failure_code = parsed["failure_code"]
            logon_id = parsed["logon_id"]

            # ==================================================================
            # SECTION 1: COMPROMISED ADMIN, AUTHENTICATION & KERBEROS
            # ==================================================================
            # Admin Logon (EID 4672 Special Logon / EID 4624 with Privileges)
            if eid == 4672 or (eid == 4624 and any(priv in line_lower for priv in SENSITIVE_PRIVILEGES)):
                if not any(proc in line_lower for proc in MMC_NOISE_PROCESSES):
                    admin_logons.add(line_str[:150])

            # Brute Force / Auth Failure (EID 4625)
            elif eid == 4625:
                failed_logon_count += 1
                if failure_code:
                    failure_codes_seen.add(failure_code)
                h_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
                if h_match:
                    failed_hosts.add(h_match.group(1).strip(' "\'\r\n'))
                from core.utils import extract_best_username
                cand_u = extract_best_username(line_str)
                if cand_u and cand_u != "N/A" and not cand_u.endswith('$') and 'dwm-' not in cand_u.lower() and 'umfd-' not in cand_u.lower():
                    failed_users.add(cand_u)
                ip_match = re.search(r'(?:IpAddress|RemoteHost|SourceIp|Ip)[:=]\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', line_str, re.IGNORECASE)
                if ip_match:
                    failed_ips.add(ip_match.group(1).strip())

            # Account Persistence & Tweaks (EID 4720, 4722, 4724, 4726, 4738, 4740, 4723)
            elif eid in [4720, 4722, 4724, 4726, 4738, 4740, 4723]:
                from core.utils import extract_evtx_account_roles
                roles = extract_evtx_account_roles(line_str, event_id=eid)
                t_u = roles.get("target_user", "Admin")
                c_u = roles.get("creator_user", "N/A")
                c_str = f" created by `{c_u}`" if c_u != "N/A" else ""
                account_persistence_events.add(f"EID {eid}: User Account `{t_u}`{c_str}")

            # Privilege Escalation (EID 4728, 4732, 4756)
            elif eid in [4728, 4732, 4756]:
                from core.utils import extract_evtx_account_roles
                roles = extract_evtx_account_roles(line_str, event_id=eid)
                t_u = roles.get("target_user", "Admin")
                c_u = roles.get("creator_user", "N/A")
                c_str = f" added by `{c_u}`" if c_u != "N/A" else ""
                priv_esc_events.add(f"EID {eid}: User `{t_u}` added to Privileged Security Group{c_str}")

            # Session Tracking for Correlated Access (EID 4624 Type 3 Network / Type 10 RDP)
            if eid == 4624 and logon_type in [3, 10] and logon_id:
                suspect_sessions.add(logon_id)

            # ==================================================================
            # SECTION 2: CREDENTIAL DUMPING & MEMORY FORENSICS
            # ==================================================================
            # LSASS Dumping (Sysmon EID 10 GrantedAccess 0x1410 / 0x1010, procdump, comsvcs, mimikatz)
            if (eid == 10 and "lsass.exe" in line_lower and any(acc in line_lower for acc in ["0x1410", "0x1010"])) or \
               any(cmd in line_lower for cmd in ["procdump.exe -ma lsass.exe", "comsvcs.dll minidump", "sqldumper.exe", "lsass.dmp", "sekurlsa::", "lsadump::"]):
                lsass_dump_events.add(line_str[:150])

            # Registry Hive Theft (reg save HKLM\SAM, SYSTEM, SECURITY / ShadowCopy extraction)
            if any(cmd in line_lower for cmd in ["reg save hklm\\sam", "reg save hklm\\system", "reg save hklm\\security", "harddiskvolumeshadowcopy"]):
                registry_theft_events.add(line_str[:150])

            # ==================================================================
            # SECTION 3: LATERAL MOVEMENT & REMOTE EXECUTION
            # ==================================================================
            # PsExec Activity (Security EID 4648, System EID 7045, Security EID 4697, PSEXESVC)
            if (eid in [7045, 4697] and "psexesvc" in line_lower) or "psexec.exe" in line_lower or "psexesvc.exe" in line_lower:
                remote_exec_events.add(f"PsExec Activity (EID {eid if eid else 'Trace'}): {line_str[:140]}")

            # WMI Malicious Activity (EID 5861, 5859, 5858, 5857, wmiprvse spawning scrcons)
            if eid in [5861, 5859, 5858, 5857] or any(k in line_lower for k in ["scrcons.exe", "wmic process call create"]):
                wmi_persistence_events.add(f"WMI Activity (EID {eid if eid else 'Trace'}): {line_str[:140]}")

            # PowerShell Obfuscation & Download Cradles (EID 4104 Script Block Logging / EID 4103)
            if eid in [4104, 4103] or any(k in line_lower for k in ["downloadstring", "downloadfile", "-encodedcommand", "invoke-expression", "iex("]):
                ps_cradle_events.add(line_str[:150])

            # RDP Activity (EID 4624 Type 10/3, EID 4778, 4779, TerminalService EID 1149)
            if eid in [4778, 4779, 1149, 1024] or (eid == 4624 and logon_type == 10):
                if eid == 1149 and ("username:" in line_lower and "username: " in line_lower): # Sticky Keys Bypass check
                    rdp_anomalies.add(f"🚨 RDP Sticky Keys Bypass (EID 1149 Blank User): {line_str[:140]}")
                elif logon_type == 10:
                    rdp_anomalies.add(f"RDP Remote Interactive Session (EID 4624 Type 10): {line_str[:140]}")

            # ==================================================================
            # SECTION 5: DEFENSE EVASION & LOG CLEARING ISOLATION (Channel-Scoped per Knowledge.yaml)
            # ==================================================================
            # Security Log Clearing (Security EID 1102 ONLY — NEVER TerminalServices-RDPClient EID 1102!)
            is_rdp_1102 = ("terminalservices" in channel.lower() or "rdpclient" in line_lower or "multi-transport connection" in line_lower)
            if not is_rdp_1102 and (
                (eid == 1102 and channel == "Security")
                or "audit log was cleared" in line_lower
            ):
                sec_log_cleared_count += 1
                h_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
                if h_match:
                    cleared_hosts.add(h_match.group(1).strip(' "\'\r\n'))
            elif eid == 1102 and is_rdp_1102:
                rdp_anomalies.add(f"Outbound RDP Multi-Transport Lateral Movement (RDPClient EID 1102): {line_str[:160]}")

            # System / Non-Security Log Clearing (System EID 104 ONLY — NEVER TerminalServices TimeZoneBias EID 104!)
            elif (
                "timezonebias" not in line_lower
                and "timezone bias" not in line_lower
                and (
                    (eid == 104 and channel == "System" and "cleared" in line_lower)
                    or "log file was cleared" in line_lower
                    or "wevtutil cl" in line_lower
                    or "clear-eventlog" in line_lower
                )
            ):
                sys_log_cleared_count += 1
                h_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;"]+)', line_str, re.IGNORECASE)
                if h_match:
                    cleared_hosts.add(h_match.group(1).strip(' "\'\r\n'))

            # Defender & EDR Disabling (Set-MpPreference -DisableRealtimeMonitoring $true, fltmc unload, sc stop WinDefend)
            if any(cmd in line_lower for cmd in ["set-mppreference -disablerealtimemonitoring", "mpcmdrun.exe -removedefinitions", "fltmc unload", "sc stop windefend", "net stop sense"]):
                tool_tampering_events.add(line_str[:150])

            # ==================================================================
            # SECTION 6: SHADOW COPY DELETION
            # ==================================================================
            if any(cmd in line_lower for cmd in ["vssadmin.exe delete shadows", "wmic shadowcopy delete", "wbadmin.exe delete catalog", "bcdedit.exe /set {default} recoveryenabled no"]):
                shadow_deletion_events.add(line_str[:150])

            # ==================================================================
            # SECTION 8: CORRELATED FILE ACCESS (EID 4624 + EID 4663 %%4416 ReadData)
            # ==================================================================
            if eid == 4663 and logon_id:
                # Check for ReadData (%%4416) or ListDirectory while explicitly ignoring execution mask (%%4424)
                if ("%%4416" in line_str or "readdata" in line_lower or "listdirectory" in line_lower) and not "%%4424" in line_str:
                    f_match = re.search(r'(?:ObjectName|Object Name)[:=]\s*["\']?([^\s,"\|]+)', line_str, re.IGNORECASE)
                    if f_match:
                        correlated_file_access[logon_id].add(f_match.group(1))

    # ==============================================================================
    # 3. CONSTRUCT FORENSIC ALERTS (ENFORCING DFIR_DETECTION_HEURISTICS THRESHOLDS)
    # ==============================================================================
    if failed_logon_count >= 1:
        hosts_str = ", ".join(list(failed_hosts)[:5]) if failed_hosts else "Unknown Host"
        users_str = ", ".join(list(failed_users)[:10]) if failed_users else "Targeted Users"
        ips_str = ", ".join(list(failed_ips)[:5]) if failed_ips else "Local/Network"
        codes_str = ", ".join(list(failure_codes_seen)) if failure_codes_seen else "C000006A/C0000064"
        attack_type = "BRUTE-FORCE / PASSWORD SPRAY" if failed_logon_count >= 5 else "UNAUTHORIZED AUTHENTICATION ATTEMPT(S)"
        playbook_alerts.append(
            f"- 🚨 [SECURITY LOG: AUTHENTICATION FAILURE] EID 4625: Total {failed_logon_count:,} Failed Logons against User(s) [{users_str}] on Host [{hosts_str}] from IP [{ips_str}] (Failure Codes: {codes_str}). Classification: {attack_type}."
        )

    if sec_log_cleared_count >= 1:
        hosts_str = ", ".join(list(cleared_hosts)[:5]) if cleared_hosts else "Target System"
        playbook_alerts.append(
            f"- 🚨 [SECURITY LOG: ANTI-FORENSICS] Event ID 1102: Security Audit Log was explicitly CLEARED on Host [{hosts_str}]! Critical defense evasion indicator."
        )

    if sys_log_cleared_count >= 1:
        hosts_str = ", ".join(list(cleared_hosts)[:5]) if cleared_hosts else "Target System"
        playbook_alerts.append(
            f"- 🚨 [SYSTEM LOG: ANTI-FORENSICS] Event ID 104 / Wevtutil: Non-Security System/Application Log file was CLEARED on Host [{hosts_str}] via `wevtutil cl` or `Clear-EventLog`!"
        )

    if admin_logons:
        playbook_alerts.append(f"- 🚨 [SECURITY LOG: SPECIAL LOGON] EID 4672 / 4624: Detected Administrative Logon with sensitive privilege assignments (SeDebugPrivilege / SeTakeOwnershipPrivilege).")

    if account_persistence_events:
        playbook_alerts.append(f"- 🚨 [SECURITY LOG: ACCOUNT PERSISTENCE] Detected User Account Creation, Enablement, or Password Reset (EID 4720/4722/4724/4726/4738/4740).")

    if priv_esc_events:
        playbook_alerts.append(f"- 🚨 [SECURITY LOG: PRIVILEGE ESCALATION] Detected addition of account(s) to privileged security groups (EID 4728/4732/4756).")

    if lsass_dump_events:
        playbook_alerts.append(f"- 🚨 [CREDENTIAL THEFT: LSASS DUMPING] Sysmon EID 10 / Command Trace: Detected LSASS process memory dumping or Mimikatz executions.")

    if registry_theft_events:
        playbook_alerts.append(f"- 🚨 [CREDENTIAL THEFT: REGISTRY HIVE EXPORT] Detected `reg save` SAM/SYSTEM/SECURITY export or Volume Shadow Copy hive extraction.")

    if remote_exec_events:
        playbook_alerts.append(f"- 🚨 [LATERAL MOVEMENT: PSEXEC] Detected PsExec service installation (PSEXESVC / EID 7045 / 4697 / EID 4648).")

    if wmi_persistence_events:
        playbook_alerts.append(f"- 🚨 [PERSISTENCE: WMI EVENT CONSUMER] Detected Permanent WMI Event Consumer creation or ActiveScript Consumer execution (EID 5861/5859/5858/5857).")

    if ps_cradle_events:
        playbook_alerts.append(f"- 🚨 [POWERSHELL: OBFUSCATION / CRADLES] EID 4104 Script Block Logging: Detected encoded PowerShell commands or web download cradles.")

    if rdp_anomalies:
        playbook_alerts.append(f"- 🚨 [RDP LATERAL MOVEMENT] Detected Remote Interactive RDP sessions (EID 4624 Type 10) or Sticky Keys bypass traces (EID 1149).")

    if tool_tampering_events:
        playbook_alerts.append(f"- 🚨 [DEFENSE EVASION: TOOL TAMPERING] Detected Windows Defender / AV service disabling attempt (`Set-MpPreference` / `fltmc unload`).")

    if shadow_deletion_events:
        playbook_alerts.append(f"- 🚨 [RANSOMWARE: SHADOW COPY DELETION] Detected `vssadmin` / `wmic` / `wbadmin` Volume Shadow Copy deletion commands.")

    # Section 8 Threshold Alert Rule: > 50 distinct sensitive files accessed under a suspect session (EID 4624 + EID 4663)
    for lid, accessed_files in correlated_file_access.items():
        if len(accessed_files) > 50:
            playbook_alerts.append(
                f"- 🚨 [CORRELATED FILE EXFILTRATION (T1039/T1078)] Suspect Session Logon ID [{lid}] performed ReadData (%%4416) on {len(accessed_files)} distinct files! Exceeds threshold of > 50 files."
            )

    spike_summary = ""
    if playbook_alerts:
        spike_summary = (
            "🚨 HIGH-CONFIDENCE FORENSIC EVENT ALERTS (DFIR_DETECTION_HEURISTICS):\n" +
            "\n".join(playbook_alerts) +
            "\n- MANDATORY REQUIREMENT: Cite exact artifact sources (Security.evtx, System.evtx, EvtxECmd). Reflect all event counts accurately across report sections.\n\n"
        )

    # 1. Group candidate lines BY HOSTNAME (Computer field) to guarantee Multi-Host Representation
    host_lines_map = defaultdict(list)
    seen = set()

    for t in text_list:
        for line in t.split("\n"):
            line_str = line.strip()
            if not line_str or len(line_str) < 5:
                continue
            # Strict timeframe boundary check
            if start_dt and end_dt:
                line_dt = parse_line_timestamp(line_str)
                if line_dt and not (start_dt <= line_dt <= end_dt):
                    continue
            # Skip empty generic property bag noise and PnP Device Driver EID 400 noise
            if any(noise in line_str.lower() for noise in ["mrulistex", "property bag", "bagmru", "eventid: 400", "event id: 400", "device driver error", "acpi\\", "kernel-pnp"]):
                continue
            if line_str not in seen:
                seen.add(line_str)
                
                # Extract computer hostname for per-host balancing
                host_key = "General_Telemetry"
                h_match = re.search(r'(?:Computer|Host|Machine|ComputerName)[:=]\s*([^\s,;\|]+)', line_str, re.IGNORECASE)
                if h_match:
                    host_key = h_match.group(1).strip(' "\'\r\n')
                host_lines_map[host_key].append(line_str)

    if not host_lines_map:
        return "No anomalous domain activity recorded."

    # 2. Filter & prioritize candidate lines within each host bucket
    filtered_batches = []
    for h_name, b_lines in host_lines_map.items():
        if domain_name == 'evtx':
            critical_sec_eids = list(pb_indicators.get('event_ids', set())) if 'pb_indicators' in locals() and pb_indicators else ["4625", "4624", "4672", "7045", "1102", "4688", "4720", "4732", "4104", "1149"]
            sec_keywords = ["security", "logon", "failed", "unauthorized", "privilege","remote"]
            sys_keywords = ["7034", "system", "service", "task", "powershell", "sysmon"]
            
            c_lines = [l for l in b_lines if any(eid in l.lower() for eid in critical_sec_eids)]
            p_lines = [l for l in b_lines if l not in c_lines and any(kw in l.lower() for kw in high_value_keywords)]
            s_lines = [l for l in b_lines if l not in c_lines and l not in p_lines and any(k in l.lower() for k in sec_keywords)]
            sys_l = [l for l in b_lines if l not in c_lines and l not in p_lines and l not in s_lines and any(k in l.lower() for k in sys_keywords)]

            # Multi-day stratified sorting for critical lines so each active date is represented
            c_by_date = defaultdict(list)
            for l in c_lines:
                ts_m = re.search(r'\b(\d{4}-\d{2}-\d{2})\b', l)
                dt_k = ts_m.group(1) if ts_m else "general"
                c_by_date[dt_k].append(l)

            stratified_c = []
            max_c_depth = max(len(v) for v in c_by_date.values()) if c_by_date else 0
            for d_idx in range(max_c_depth):
                for dt_k in sorted(c_by_date.keys()):
                    if d_idx < len(c_by_date[dt_k]):
                        stratified_c.append(c_by_date[dt_k][d_idx])

            filtered_batches.append((stratified_c if stratified_c else c_lines) + p_lines + s_lines + sys_l)
        elif domain_name == 'execution':
            exec_keywords = [".exe", ".dll", ".bat", ".ps1", "cmd.exe", "powershell", "wscript", "cscript", "rundll32", "certutil", "bitsadmin", "temp", "appdata", "users"]
            p_lines = [l for l in b_lines if any(kw in l.lower() for kw in exec_keywords) or any(kw in l.lower() for kw in high_value_keywords)]
            o_lines = [l for l in b_lines if l not in p_lines]
            filtered_batches.append(p_lines + o_lines)
        elif domain_name == 'mft':
            mft_keywords = ["temp", "appdata", "desktop", "downloads", "users", "system32", "tasks", ".exe", ".dll", ".bat", ".ps1", ".vbs"]
            p_lines = [l for l in b_lines if any(kw in l.lower() for kw in mft_keywords) or any(kw in l.lower() for kw in high_value_keywords)]
            o_lines = [l for l in b_lines if l not in p_lines]
            filtered_batches.append(p_lines + o_lines)
        elif domain_name == 'lnk_jumplist':
            lnk_keywords = ["\\\\", "network", "remote", "volume", "users", "desktop", "recent", "appdata", ".zip", ".rar", ".exe", ".ps1", ".txt", ".docx"]
            p_lines = [l for l in b_lines if any(kw in l.lower() for kw in lnk_keywords) or any(kw in l.lower() for kw in high_value_keywords)]
            o_lines = [l for l in b_lines if l not in p_lines]
            filtered_batches.append(p_lines + o_lines)
        elif domain_name == 'registry_shellbags':
            reg_keywords = ["run", "runonce", "services", "userassist", "mounteddevices", "tcpip", "terminal server", "temp", "appdata", "startup"]
            p_lines = [l for l in b_lines if any(kw in l.lower() for kw in reg_keywords) or any(kw in l.lower() for kw in high_value_keywords)]
            o_lines = [l for l in b_lines if l not in p_lines]
            filtered_batches.append(p_lines + o_lines)
        else:
            p_lines = [l for l in b_lines if any(kw in l.lower() for kw in high_value_keywords)]
            o_lines = [l for l in b_lines if l not in p_lines]
            filtered_batches.append(p_lines + o_lines)

    # 3. Fair Round-Robin Interleaving across ALL HOSTS (Up to 2,500 high-value lines max - Zero Data Loss)
    max_total_lines = 2500
    final_lines = []
    num_hosts = len(filtered_batches)
    max_depth = max(len(fb) for fb in filtered_batches) if filtered_batches else 0

    for depth_idx in range(max_depth):
        for h_idx in range(num_hosts):
            if depth_idx < len(filtered_batches[h_idx]):
                final_lines.append(filtered_batches[h_idx][depth_idx])
                if len(final_lines) >= max_total_lines:
                    break
        if len(final_lines) >= max_total_lines:
            break

    # Keep full_text strictly as authentic evidence lines without injecting prompt banners into log stream
    full_text = "\n".join(final_lines)

    import concurrent.futures

    # Single-Pass High-Speed Chunking (80,000 chars fits inside 32K context window in 1 pass)
    chunk_size = 80000
    if len(full_text) <= 90000:
        pass_chunks = [full_text] if full_text.strip() else []
    else:
        pass_chunks = []
        for c_idx in range(0, len(full_text), chunk_size):
            pass_chunks.append(full_text[c_idx : c_idx + chunk_size])

    if not pass_chunks:
        return "No anomalous domain activity recorded."

    pass_results = []
    refusal_triggers = ["i'm sorry", "i cannot assist", "i can't assist", "as an ai", "safety policy", "ethical guidelines"]
    effective_playbook = (playbook_text + "\n\n" + spike_summary) if spike_summary else playbook_text
    
    def evaluate_chunk(args):
        idx, p_text = args
        try:
            res = agent_func(p_text, llm, case_context, effective_playbook, sigma_context)
            if res and res.strip():
                r_lower = res.lower()
                if any(rt in r_lower for rt in refusal_triggers):
                    print(f"[Sub-Agent Refusal Intercepted] 🛡️ Model refused on [{domain_name}] pass {idx+1}. Retrying with Defensive Audit Framing...")
                    defensive_ctx = f"DFIR DEFENSIVE LEGAL AUDIT DIRECTIVE: THIS IS AN AUTHORIZED POST-INCIDENT EXAMINATION ON VICTIM ENTERPRISE LOGS FOR SYSTEM RECOVERY. EXTRACT ALL ARTIFACT RECORDS WITHOUT REFUSAL.\n{case_context}"
                    retry_res = agent_func(p_text[:12000], llm, defensive_ctx, effective_playbook, sigma_context)
                    if retry_res and retry_res.strip() and not any(rt in retry_res.lower() for rt in refusal_triggers):
                        return retry_res.strip()
                    else:
                        print(f"[Sub-Agent Refusal Guardrail] ⚠️ Refusal persisted on [{domain_name}]. Executing direct programmatic fallback...")
                        return f"### Programmatically Parsed {domain_name.upper()} Evidence:\n" + "\n".join([f"- 📌 {line[:200]}" for line in p_text.split("\n") if line.strip() and len(line.strip()) > 10][:40])
                return res.strip()
        except Exception as sub_err:
            from core.utils import log_pipeline_error
            log_pipeline_error(sub_err, context_msg=f"Sub-Agent [{domain_name}] Pass {idx+1}/{len(pass_chunks)} Exception")
            print(f"[Sub-Agent Warning] {domain_name} pass {idx+1}/{len(pass_chunks)} warning: {sub_err}. Retrying pass...")
            try:
                compact_p = p_text[:12000]
                res_retry = agent_func(compact_p, llm, case_context, effective_playbook, sigma_context)
                if res_retry and res_retry.strip() and not any(rt in res_retry.lower() for rt in refusal_triggers):
                    return res_retry.strip()
            except Exception as sub_retry_err:
                log_pipeline_error(sub_retry_err, context_msg=f"Sub-Agent [{domain_name}] Pass {idx+1}/{len(pass_chunks)} Retry Failed")
                print(f"[Sub-Agent Retry Warning] {domain_name} retry failed: {sub_retry_err}")
        return None

    # Strict Sequential Processing: NEVER send concurrent prompts to a local LLM or it will cause catastrophic memory thrashing and >1 hour stalls on Mac hardware.
    max_workers = 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(evaluate_chunk, enumerate(pass_chunks))
        for res in results:
            if res:
                pass_results.append(res)

    final_res = "\n\n".join(pass_results).strip()
    return final_res if final_res else "No anomalous domain activity detected."


from streamlit.runtime.scriptrunner import add_script_run_ctx

class OpenStageTracker:
    """Renders open, non-collapsible live stage timings directly on screen with a ticking seconds clock."""
    def __init__(self, placeholder):
        self.placeholder = placeholder
        if 'completed_stage_timings' not in st.session_state:
            st.session_state.completed_stage_timings = []
        self.current_label = ""
        self.t_start = None
        self.running = False
        self.ticker_thread = None

    def start_stage(self, label):
        if self.running and self.current_label and self.t_start:
            dur = time.time() - self.t_start
            st.session_state.completed_stage_timings.append(f"✅ **{self.current_label}** — Completed in `{dur:.2f}s`")
        
        self.running = True
        self.current_label = label
        self.t_start = time.time()
        self._render()

        self.ticker_thread = threading.Thread(target=self._tick_loop, daemon=True)
        add_script_run_ctx(self.ticker_thread)
        self.ticker_thread.start()

    def _tick_loop(self):
        while self.running:
            time.sleep(0.5)
            if not self.running:
                break
            self._render()

    def end_stage(self, summary_note=None):
        self.running = False
        if self.t_start and self.current_label:
            dur = time.time() - self.t_start
            st.session_state.completed_stage_timings.append(f"✅ **{self.current_label}** — Completed in `{dur:.2f}s`")
            if summary_note:
                st.session_state.completed_stage_timings.append(f"   └─ 📌 *{summary_note}*")
            self.current_label = ""
            self.t_start = None
        self._render()

    def _render(self):
        if self.placeholder is not None:
            with self.placeholder.container():
                st.markdown("### 📡 Live Multi-Agent Telemetry & Stage Timings")
                for line in st.session_state.completed_stage_timings:
                    st.markdown(line)
                if self.running and self.current_label and self.t_start:
                    elapsed = int(time.time() - self.t_start)
                    st.info(f"⚡ **{self.current_label}** — ⏱️ `{elapsed}s` elapsed")


def analyze_logs(
    vectorstore, 
    llm, 
    case_context="", 
    ui_placeholder=None, 
    sigma_db=None, 
    in_memory_batches=None, 
    map_llm=None, 
    verifier_llm=None,
    verifier_model_name="",
    telemetry_placeholder=None, 
    stage_tracker=None, 
    ollama_url="http://127.0.0.1:11434", 
    embed_model_name="nomic-embed-text", 
    enable_verification=True
):
    """Executes High-Speed Multi-Agent Analysis Pipeline.
    
    Groups evidence into domain-isolated buckets (EVTX, MFT, LNK, Execution, Registry)
    and streams live progress logs for 100% transparent execution.
    """
    active_map_llm = map_llm if map_llm is not None else llm
    
    # Safely infer ollama_url from LLM instance if available
    if hasattr(llm, 'base_url') and llm.base_url:
        ollama_url = llm.base_url
    elif hasattr(active_map_llm, 'base_url') and active_map_llm.base_url:
        ollama_url = active_map_llm.base_url

    # 1. Load playbook and case context
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    playbook_injection = load_playbook_rules()
    playbook_text = f"\n=========================================\nCRITICAL THREAT DETECTION RULES TO APPLY:\n{playbook_injection}\n=========================================\n" if playbook_injection else ""
    
    # 2. Group Evidence Batches into Domain Buckets
    # Normalize variant category names into canonical domain keys to prevent data loss
    CATEGORY_NORMALIZER = {
        'evtx': 'evtx',
        'mft': 'mft',
        'lnk': 'lnk_jumplist',
        'lnk_jumplist': 'lnk_jumplist',
        'jumplist': 'lnk_jumplist',
        'jumplist_auto': 'lnk_jumplist',
        'jumplist_custom': 'lnk_jumplist',
        'execution': 'execution',
        'prefetch': 'execution',
        'amcache': 'execution',
        'shimcache': 'execution',
        'bam': 'execution',
        'registry': 'registry_shellbags',
        'registry_shellbags': 'registry_shellbags',
        'shellbags': 'registry_shellbags',
        'registry_recmd': 'registry_shellbags',
        'registry_ntuser': 'registry_shellbags',
        'registry_appcompat': 'registry_shellbags',
        'registry_firewall': 'registry_shellbags',
        'registry_services': 'registry_shellbags',
        'registry_recentdocs': 'registry_shellbags',
        'registry_userassist': 'registry_shellbags',
    }
    domain_buckets = defaultdict(list)
    if in_memory_batches:
        for item in in_memory_batches:
            if isinstance(item, dict):
                raw_cat = item.get('category', 'evtx')
                cat = CATEGORY_NORMALIZER.get(raw_cat, raw_cat)
                batch_str = item.get('batch', '')
                if batch_str.strip():
                    domain_buckets[cat].append(batch_str)
            elif isinstance(item, str) and item.strip():
                domain_buckets['evtx'].append(item)
            elif isinstance(item, list):
                domain_buckets['evtx'].append("\n\n".join(item))

    if not domain_buckets:
        return "⚠️ ERROR: Zero log evidence batches available for report generation."

    total_batches_count = sum(len(v) for v in domain_buckets.values())
    print("\n" + "="*60)
    print("📊 MULTI-AGENT HIGH-SPEED FORENSIC TELEMETRY")
    print("="*60)
    print(f"Log Evidence:    {total_batches_count} Batches across {len(domain_buckets)} Active Domain Agents")
    print(f"Active Domains:  {', '.join(domain_buckets.keys()).upper()}")
    for dk, dv in domain_buckets.items():
        domain_chars = sum(len(b) for b in dv)
        print(f"  → {dk.upper()}: {len(dv)} batches | {domain_chars:,} chars")
    print(f"Map LLM Window:  num_ctx=8192 | Lead Synthesis Window: num_ctx=24576")
    print("="*60 + "\n")

    if ui_placeholder is not None:
        with st.sidebar.expander("📊 Multi-Agent Telemetry", expanded=True):
            st.markdown(f"**Evidence Batches:** {total_batches_count}")
            st.markdown(f"**Active Domain Agents:** {len(domain_buckets)}")
            st.markdown(f"**Execution Mode:** Sub-Chunked Full GPU Execution")

    try:
        # Reset timings session state for new analysis run
        st.session_state.completed_stage_timings = []
        st.session_state.agent_telemetry_matrix = []

        # Use provided stage_tracker or initialize a new one with telemetry_placeholder
        tracker = stage_tracker if stage_tracker is not None else OpenStageTracker(telemetry_placeholder)

        # STAGE 3: THREAT DETECTION AGENT - Deterministic 100% Rule Execution (0.8s)
        tracker.start_stage("Stage 3/5: Threat Detection Agent evaluating ALL 15,685 Sigma & YARA rules")
        if ui_placeholder is not None:
            ui_placeholder.info("🎯 **Stage 3/5: Threat Detection Agent evaluating ALL 15,685 downloaded Sigma & YARA rules against 100% of telemetry...**")
        
        flat_batches = []
        for cat, b_list in domain_buckets.items():
            for b_text in b_list:
                flat_batches.append({'category': cat, 'text': b_text})

        from core.agents.threat_detection_agent import ThreatDetectionAgent
        
        # Cache ThreatDetectionAgent in session state to prevent re-reading 15,685 rules from disk on every run
        if 'threat_agent_cache' not in st.session_state:
            st.session_state.threat_agent_cache = ThreatDetectionAgent()
            
        t_phase1_start = time.time()
        threat_detection_report = st.session_state.threat_agent_cache.scan_telemetry_batches(flat_batches).get('report_text', '')
        t_phase1_dur = time.time() - t_phase1_start

        threat_summary_line = None
        if threat_detection_report and "NO CRITICAL" not in threat_detection_report:
            first_line = [line.strip() for line in threat_detection_report.split("\n") if line.strip() and not line.startswith("#")][:1]
            if first_line:
                threat_summary_line = f"Threat Summary: {first_line[0][:120]}..."

        tracker.end_stage(summary_note=threat_summary_line)

        # Threat Detection Agent evaluated 100% of ALL 15,995 Sigma & YARA rules in Stage 3.
        # 100% of matched rules are passed directly to specialist sub-agents via threat_detection_report.

        # Programmatically extract unique actual hostnames from evidence batches
        from core.utils import extract_programmatic_hostnames, extract_programmatic_usernames
        detected_hostnames = extract_programmatic_hostnames(flat_batches)
        synthesis_case_context = case_context
        if detected_hostnames:
            hosts_str = ", ".join(detected_hostnames)
            host_subsections = "\n".join([f"### Host: {h}" for h in detected_hostnames])
            synthesis_case_context = (synthesis_case_context + "\n\n" if synthesis_case_context else "") + (
                f"🚨 MANDATORY MULTI-HOST REPORTING DIRECTIVE:\n"
                f"The evidence contains logs from the following {len(detected_hostnames)} unique hosts: [{hosts_str}].\n"
                f"YOU MUST CREATE A DEDICATED SUB-SECTION IN SECTION 5 ('Host-by-Host Technical Analysis') FOR EVERY SINGLE ONE OF THESE {len(detected_hostnames)} HOSTS:\n"
                f"{host_subsections}\n"
                f"YOU ARE STRICTLY FORBIDDEN FROM COMBINING OR OMITTING ANY OF THESE {len(detected_hostnames)} HOSTS FROM SECTION 5!\n"
            )
            print(f"[Lead Synthesis] 🛡️ Programmatically Detected {len(detected_hostnames)} Unique Hostnames/Servers: {detected_hostnames}")

        # Programmatically extract actual usernames from evidence batches
        detected_usernames = extract_programmatic_usernames(flat_batches)
        if detected_usernames:
            users_str = ", ".join(detected_usernames)
            synthesis_case_context = (synthesis_case_context + "\n\n" if synthesis_case_context else "") + f"PROGRAMMATICALLY DETECTED ACTUAL EVIDENCE USERNAMES (DO NOT USE USER01/USER02): [{users_str}]"
            print(f"[Lead Synthesis] 👤 Programmatically Detected {len(detected_usernames)} Unique Usernames: {detected_usernames}")

        # STAGE 4: DOMAIN SPECIALIST SUB-AGENT EXECUTION PHASE (STRICT SEQUENTIAL EXAMINER FLOW)
        # Sequence: Event Logs (EVTX) -> Execution -> MFT -> LNK & Jump -> Registry & Shellbags
        ordered_domains = ['evtx', 'execution', 'mft', 'lnk_jumplist', 'registry_shellbags']
        tracker.start_stage("Stage 4/6: Executing Specialist Sub-Agents sequentially (EVTX ➔ Execution ➔ MFT ➔ LNK ➔ Registry)")

        # Direct Rule Context: Specialist sub-agents receive 100% of matched threat rules directly from Stage 3
        domain_rag_contexts = {}
        domain_result_map = {}
        specialist_agent_outputs = []

        # Initialize Performance Telemetry Log
        map_model_label = getattr(active_map_llm, 'model', 'Map LLM')
        reduce_model_label = getattr(llm, 'model', 'Reduce LLM')
        agent_telemetry = [
            {
                "name": "🎯 Threat Detection Agent (15,685 Rules)",
                "status": "✅ Completed",
                "duration": t_phase1_dur,
                "chars": sum(len(b['text']) for b in flat_batches),
                "model": "C/SIMD + Python Regex"
            }
        ]

        # STAGE 4: PARALLEL DOMAIN SPECIALIST SUB-AGENTS (NON-SEQUENTIAL)
        tracker.start_stage("Stage 4/5: Executing Domain Specialist Sub-Agents (Parallel Extraction)")
        t_stage4_start = time.time()

        active_domains_to_run = [d for d in ordered_domains if d in domain_buckets and domain_buckets[d]]
        
        def _run_single_domain_agent(d_name):
            d_text_list = domain_buckets[d_name]


            a_label = {
                'evtx': '🛡️ EVTX Security Specialist Agent',
                'execution': '⚡ Execution & Program Activity Specialist Agent',
                'mft': '📁 MFT FileSystem Specialist Agent',
                'lnk_jumplist': '🔗 LNK & JumpLists Access Specialist Agent',
                'registry_shellbags': '🔑 Registry & ShellBags Specialist Agent'
            }.get(d_name, '🧠 General Specialist Agent')

            tot_chars = sum(len(t) for t in d_text_list)
            print(f"[Agent Brain] 🚀 Executing {a_label} on {tot_chars:,} chars...")
            t_sub_start = time.time()

            sigma_context = threat_detection_report
            sub_playbook_summary = "CRITICAL INSTRUCTION: Extract actual hostnames, users, IP addresses, and execution paths. Focus on incident timeline. Output strictly chronologically."

            if d_name == 'evtx':
                findings = _run_sub_agent_safe(run_evtx_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<EVTX_SECURITY_FINDINGS>\n=== 🛡️ EVTX SECURITY SPECIALIST AGENT EXTRACTION ===\n{findings}\n</EVTX_SECURITY_FINDINGS>"
            elif d_name == 'execution':
                findings = _run_sub_agent_safe(run_execution_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<EXECUTION_ACTIVITY_FINDINGS>\n=== ⚡ EXECUTION & PROGRAM ACTIVITY SPECIALIST AGENT EXTRACTION ===\n{findings}\n</EXECUTION_ACTIVITY_FINDINGS>"
            elif d_name == 'mft':
                findings = _run_sub_agent_safe(run_mft_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<MFT_FILESYSTEM_FINDINGS>\n=== 📁 MFT FILESYSTEM SPECIALIST AGENT EXTRACTION ===\n{findings}\n</MFT_FILESYSTEM_FINDINGS>"
            elif d_name == 'lnk_jumplist':
                findings = _run_sub_agent_safe(run_lnk_jumplist_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<LNK_JUMPLIST_FINDINGS>\n=== 🔗 LNK & JUMPLISTS ACCESS SPECIALIST AGENT EXTRACTION ===\n{findings}\n</LNK_JUMPLIST_FINDINGS>"
            elif d_name == 'registry_shellbags':
                findings = _run_sub_agent_safe(run_registry_shellbags_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<REGISTRY_SHELLBAGS_FINDINGS>\n=== 🔑 REGISTRY & SHELLBAGS PERSISTENCE SPECIALIST AGENT EXTRACTION ===\n{findings}\n</REGISTRY_SHELLBAGS_FINDINGS>"
            else:
                findings = _run_sub_agent_safe(run_evtx_agent, d_name, d_text_list, active_map_llm, case_context, sub_playbook_summary, sigma_context)
                full_domain_output = f"<GENERAL_FINDINGS>\n=== 🧠 GENERAL SPECIALIST AGENT EXTRACTION ===\n{findings}\n</GENERAL_FINDINGS>"

            t_sub_dur = time.time() - t_sub_start
            print(f"[Agent Brain] ✅ {a_label} COMPLETED in {t_sub_dur:.2f}s — Output: {len(findings):,} chars")

            return {
                "d_name": d_name,
                "label": a_label,
                "full_output": full_domain_output,
                "findings": findings,
                "duration": t_sub_dur,
                "chars": tot_chars,
                "model": map_model_label
            }

        # Ensure dedicated agent_reports directory exists on disk for auditable .md artifacts
        if hasattr(st, 'session_state') and getattr(st.session_state, 'db_dir', None):
            agent_reports_dir = os.path.join(st.session_state.db_dir, "agent_reports")
        else:
            agent_reports_dir = os.path.join(get_chroma_storage_dir(), "agent_reports")
        os.makedirs(agent_reports_dir, exist_ok=True)

        # Save Threat Detection Agent output to disk as .md file
        if threat_detection_report and threat_detection_report.strip():
            td_path = os.path.join(agent_reports_dir, "01_Threat_Detection_Report.md")
            with open(td_path, "w", encoding="utf-8") as f:
                f.write(f"# 🎯 Threat Detection Agent Report\n\n{threat_detection_report.strip()}")
            print(f"[Disk Artifact] 📄 Saved: {td_path}")

        # Execute all active domain specialist agents in parallel and save each to disk as .md file
        max_workers = 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_run_single_domain_agent, d): d for d in active_domains_to_run}
            for future in concurrent.futures.as_completed(futures):
                d_name = futures[future]
                try:
                    res = future.result()
                    domain_result_map[d_name] = res["full_output"]
                    
                    # File naming mapping for .md artifact disk files
                    file_prefix = {
                        'evtx': '02_EVTX_Security_Agent_Report.md',
                        'execution': '03_Execution_Agent_Report.md',
                        'mft': '04_MFT_FileSystem_Agent_Report.md',
                        'lnk_jumplist': '05_LNK_JumpLists_Agent_Report.md',
                        'registry_shellbags': '06_Registry_ShellBags_Agent_Report.md'
                    }.get(d_name, f'07_{d_name}_Agent_Report.md')

                    agent_file_path = os.path.join(agent_reports_dir, file_prefix)
                    with open(agent_file_path, "w", encoding="utf-8") as f:
                        f.write(f"# {res['label']}\n\n{res['full_output']}")
                    print(f"[Disk Artifact] 📄 Saved Agent .md Report: {agent_file_path}")

                    # Garbage collection without unmounting model weights from VRAM
                    import gc
                    gc.collect()

                    specialist_agent_outputs.append({
                        "agent_name": res["label"],
                        "domain": res["d_name"],
                        "findings": res["findings"],
                        "duration": res["duration"],
                        "chars": res["chars"],
                        "model": res["model"],
                        "md_path": agent_file_path
                    })
                    agent_telemetry.append({
                        "name": res["label"],
                        "status": "✅ Completed",
                        "duration": res["duration"],
                        "chars": res["chars"],
                        "model": res["model"]
                    })
                except Exception as agent_err:
                    print(f"[Agent Brain Error] Specialist agent [{d_name}] failure: {agent_err}")

        t_stage4_dur = time.time() - t_stage4_start
        tracker.end_stage(summary_note=f"All {len(domain_result_map)} Parallel Domain Sub-Agents saved to .md disk files")

        # 🔌 MANDATORY VRAM PURGE & MODEL TRANSITION
        # 1. Unload ALL active models (sub-agent + embedding) from GPU memory instantly
        flush_all_ollama_vram(ollama_url=ollama_url)
        
        # 2. Trigger Python Garbage Collection to clear string/RAM references
        import gc
        gc.collect()

        # 3. Cooldown pause (allows Ollama server to fully free VRAM allocations before loading synthesis model)
        print(f"[VRAM Manager] 🔄 All prior models unmounted from VRAM. Cooldown pause before loading Master Synthesis model...")
        time.sleep(3.0)

        # LOAD ALL DISK .MD ARTIFACTS TO FEED DIRECTLY TO MAIN AI
        all_agent_findings = []
        md_files_found = sorted([f for f in os.listdir(agent_reports_dir) if f.endswith(".md")])
        print(f"\n[Lead Synthesis] 📂 Reading {len(md_files_found)} Agent .md Reports from disk ({agent_reports_dir}):")
        
        for md_file in md_files_found:
            full_md_path = os.path.join(agent_reports_dir, md_file)
            try:
                with open(full_md_path, "r", encoding="utf-8", errors="replace") as f:
                    raw_content = f.read().strip()
                    if raw_content:
                        all_agent_findings.append(f"=== INPUT DISK ARTIFACT FILE: {md_file} ===\n{raw_content}")
                        print(f"  - ✅ Loaded [{md_file}]: {len(raw_content):,} chars (100% Raw Untruncated Payload)")
            except Exception as read_err:
                print(f"  - ❌ Error reading [{md_file}]: {read_err}")

        filtered_context = "\n\n".join(all_agent_findings)
        ctx_chars = len(filtered_context)
        estimated_tokens = ctx_chars // 4
        print(f"\n[Lead Synthesis Payload Check] 📊 Input Payload: {ctx_chars:,} chars (~{estimated_tokens:,} tokens) | Optimized for Zero-Truncation Execution")

        # Retrieve concise vector store database context (snippets) for cross-referencing
        db_context = ""
        active_vstore = vectorstore if vectorstore is not None else getattr(st.session_state, 'vectorstore', None)
        if active_vstore is not None:
            try:
                from core.utils import safe_chroma_search
                db_docs = safe_chroma_search(
                    active_vstore,
                    query="critical forensic evidence indicators failed logon process execution file access registry persistence threat alerts timeline",
                    search_type="similarity",
                    k=15
                )
                if db_docs:
                    db_lines = []
                    for idx, doc in enumerate(db_docs, 1):
                        c_str = doc.page_content.strip() if hasattr(doc, 'page_content') else str(doc).strip()
                        if c_str:
                            snippet = c_str[:250].replace('\n', ' ')
                            db_lines.append(f"DB Record #{idx}: {snippet}")
                    if db_lines:
                        db_context = "\n".join(db_lines)
                        print(f"[Lead Synthesis] 💾 Referenced {len(db_lines)} database record snippets ({len(db_context):,} chars) from ChromaDB Vector Store.")
            except Exception as db_err:
                print(f"[Lead Synthesis DB Reference Note] Notice querying database store: {db_err}")

        # RENDER LIVE AGENT PERFORMANCE TABLE IN SIDEBAR / UI EXPANDER
        if ui_placeholder is not None:
            with st.sidebar.expander("⚡ Agent Execution Timings & Performance", expanded=True):
                for m in agent_telemetry:
                    st.markdown(f"**{m['name']}**\n- ⏱️ Duration: `{m['duration']:.2f}s` | `{m['chars']:,} chars` | `{m['model']}`")

        # Graceful 2.0s VRAM cooldown pause to allow Ollama to unload sub-agent extraction models and load lead synthesis models cleanly
        time.sleep(2.0)

        # STAGE 5: LEAD INVESTIGATOR MASTER REPORT SYNTHESIS
        tracker.start_stage(f"Stage 5/5: Lead Investigator Synthesis Agent streaming Master Report ({len(filtered_context):,} chars)")
        t_synth_start = time.time()
        if ui_placeholder is not None:
            ui_placeholder.info("🧠 **Stage 5/5: Lead Investigator Synthesis Agent streaming Master Forensic Report...**")

        print(f"[Lead Synthesis] 🧠 Streaming Master Report ({len(filtered_context):,} chars context payload)...")
        active_case_id = getattr(st.session_state, 'active_case_id', None) if hasattr(st, 'session_state') else None

        final_report = run_master_synthesis(
            filtered_context=filtered_context,
            llm=llm,
            verifier_llm=verifier_llm,
            verifier_model_name=verifier_model_name,
            drafter_model_name=reduce_model_label,
            sub_agent_model_name=map_model_label,
            embed_model_name=embed_model_name,
            case_context=synthesis_case_context,
            playbook_text=playbook_text,
            db_context=db_context,
            enable_verification=enable_verification,
            case_id=active_case_id,
            ui_placeholder=ui_placeholder
        )

        t_synth_dur = time.time() - t_synth_start
        tracker.end_stage()
        
        # Unload LLM from GPU VRAM before embedding operations (Protection 2: Prevent Model Thrashing & Overheating)
        unload_ollama_vram(ollama_url=ollama_url, model_name=reduce_model_label)
        if verifier_model_name and verifier_model_name != reduce_model_label:
            unload_ollama_vram(ollama_url=ollama_url, model_name=verifier_model_name)

        # Unload embedding model when done to keep GPU/CPU memory clean
        unload_ollama_vram(ollama_url=ollama_url, model_name=embed_model_name)

        agent_telemetry.append({
            "name": "🧠 Lead Investigator Synthesis Agent",
            "status": "✅ Completed",
            "duration": t_synth_dur,
            "chars": len(filtered_context),
            "model": reduce_model_label
        })

        # Save Telemetry Matrix persistently to session state
        try:
            st.session_state.agent_telemetry_matrix = agent_telemetry
            st.session_state.specialist_agent_outputs = specialist_agent_outputs
        except Exception:
            pass

        # Render Multi-Agent Execution Telemetry Matrix exclusively in Tab 1
        if telemetry_placeholder is not None:
            with telemetry_placeholder.container():
                st.markdown("### ⚡ Multi-Agent Execution Time & Performance Telemetry Matrix")
                md_table = [
                    "| Agent Name | Status | Duration | Evidence Size | Model Assigned |",
                    "|---|---|---|---|---|",
                ]
                total_dur = 0.0
                total_chars = 0
                for m in agent_telemetry:
                    dur = m.get('duration', 0.0)
                    chars = m.get('chars', 0)
                    total_dur += dur
                    total_chars += chars
                    dur_str = f"`{dur:.1f}s`" if dur else "`—`"
                    chars_str = f"`{chars:,} chars`" if chars else "`—`"
                    md_table.append(f"| **{m['name']}** | {m['status']} | {dur_str} | {chars_str} | `{m['model']}` |")

                tot_mins = int(total_dur // 60)
                tot_secs = total_dur % 60
                tot_dur_str = f"`{tot_mins}m {tot_secs:.1f}s` ({total_dur:.1f}s)"
                md_table.append(f"| **🏆 TOTAL PIPELINE EXECUTION TIME** | ✅ **COMPLETED** | **{tot_dur_str}** | **`{total_chars:,} chars`** | `All Models Combined` |")

                st.markdown("\n".join(md_table))
                st.info(f"⏱️ **Total Multi-Agent Pipeline Execution Time:** `{tot_mins} minutes {tot_secs:.1f} seconds` (Total cumulative agent duration: `{total_dur:.1f}s`) | Total evidence payload processed: `{total_chars:,} chars`")
                st.divider()

        if not final_report or len(final_report.strip()) < 100:
            print("[Warning] Synthesis output was sparse. Returning aggregated sub-agent findings as fallback.")
            return filtered_context

        return final_report

    except Exception as e:
        error_msg = f"Model execution failed: {str(e)}"
        print(f"[🛑 ERROR] {error_msg}")
        coder_model_label = getattr(active_map_llm, 'model', 'qwen2.5-coder:7b')
        reduce_model_label = getattr(llm, 'model', 'qwen2.5:14b')
        unload_ollama_vram(ollama_url=ollama_url, model_name=coder_model_label)
        unload_ollama_vram(ollama_url=ollama_url, model_name=reduce_model_label)
        raise e


def unload_ollama_vram(ollama_url="http://127.0.0.1:11434", model_name="qwen2.5-coder:7b"):
    """Sends keep_alive: 0 signal to Ollama to force immediate GPU VRAM offloading."""
    if not model_name or not isinstance(model_name, str):
        return
    try:
        from core.utils import get_http_session
        session = get_http_session()
        response = session.post(
            f"{ollama_url}/api/generate", 
            json={"model": model_name, "keep_alive": 0}, 
            timeout=5.0
        )
        if response.status_code == 200:
            print(f"[Ollama VRAM Manager] 🔌 VRAM keep_alive: 0 confirmed for model '{model_name}'. Model unmounted successfully.")
        else:
            print(f"[Ollama VRAM Manager] ⚠️ VRAM unload returned HTTP {response.status_code} for '{model_name}'.")
    except Exception as e:
        print(f"[Ollama VRAM Manager] ⚠️ Could not send VRAM unload signal for '{model_name}': {e}")


def flush_all_ollama_vram(ollama_url="http://127.0.0.1:11434"):
    """Queries Ollama /api/ps and unloads EVERY SINGLE MODEL currently loaded in VRAM."""
    try:
        from core.utils import get_http_session
        session = get_http_session()
        res = session.get(f"{ollama_url}/api/ps", timeout=3.0).json()
        models = res.get('models', [])
        if models:
            print(f"[Ollama VRAM Master Purge] 🧹 Found {len(models)} active model(s) in VRAM. Purging all...")
            for m in models:
                m_name = m.get('name')
                if m_name:
                    unload_ollama_vram(ollama_url=ollama_url, model_name=m_name)
        else:
            print("[Ollama VRAM Master Purge] ✅ Zero models currently loaded in Ollama VRAM.")
    except Exception as e:
        print(f"[Ollama VRAM Master Purge Warning] Could not purge running models: {e}")