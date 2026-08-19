# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# AE_Forensic_AI - Centralized Timeframe & Artifact Pre-Filtering Engine
# ==============================================================================
# core/pre_filter.py
# Python Pre-Filter Engine: Scans CSV rows using deterministic Regex to drop noise
# and slices raw evidence text strictly by incident timeframe boundaries.

import os
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set

# Timestamp extraction regex supporting standard ISO formats with T or space and subseconds
RE_TIMESTAMP = re.compile(r'\b(\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b')


def parse_line_timestamp(line: str) -> Optional[datetime]:
    """Extracts datetime object from any forensic log string."""
    m = RE_TIMESTAMP.search(line)
    if m:
        ts_str = m.group(1).replace('T', ' ')
        try:
            return datetime.strptime(ts_str.split('.')[0], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    return None


def parse_incident_timeframe(context_text: str) -> Tuple[Optional[datetime], Optional[datetime]]:
    """Extracts bounding timeframe (start_dt, end_dt) from context string."""
    if not context_text:
        return None, None
    matches = RE_TIMESTAMP.findall(context_text)
    if len(matches) >= 2:
        try:
            dts = [datetime.strptime(m.replace('T', ' ').split('.')[0], "%Y-%m-%d %H:%M:%S") for m in matches[:2]]
            return min(dts), max(dts)
        except ValueError:
            pass
    return None, None


def pre_filter_evidence_by_timeframe(raw_text: str, start_dt: Optional[datetime], end_dt: Optional[datetime]) -> str:
    """
    Filters raw evidence text line-by-line against timeframe boundaries.
    Preserves headers and chronologically sorts surviving lines.
    """
    if not raw_text or not raw_text.strip():
        return ""
    if not start_dt or not end_dt:
        return raw_text  # No bounding window specified, return as-is

    lines = raw_text.splitlines()
    in_scope_lines = []
    header_lines = []

    for line in lines:
        line_clean = line.strip()
        if not line_clean:
            continue
        if line_clean.startswith("#") or line_clean.startswith("===") or line_clean.startswith("---"):
            header_lines.append(line_clean)
            continue

        dt = parse_line_timestamp(line_clean)
        if dt:
            if start_dt <= dt <= end_dt:
                in_scope_lines.append((dt, line_clean))
        else:
            # Preserve lines without timestamps if they contain critical artifact metadata
            in_scope_lines.append((datetime.min, line_clean))

    if not in_scope_lines:
        return "No anomalous domain activity recorded."

    # Chronologically sort in-scope records
    in_scope_lines.sort(key=lambda x: x[0])
    sorted_content = "\n".join([item[1] for item in in_scope_lines])

    return "\n".join(header_lines) + "\n\n" + sorted_content if header_lines else sorted_content


# ==========================================
# BASELINE EVENT IDS — HARDCODED SAFETY NET
# These will ALWAYS be tracked even if not in Knowledge.yaml.
# Comprehensive list extracted from the full Knowledge.yaml playbook.
# ==========================================
BASELINE_SAFE_EVENT_IDS = {
    # --- COMPROMISED ADMIN & AUTH TRACKING ---
    "4672",  # Special Logon
    "4624",  # Success Logon
    "4625",  # Failed Logon
    "4634",  # Logoff
    "4647",  # User Initiated Logoff
    "4648",  # Logon using explicit credentials
    "4798",  # Local Group Enumeration
    "4799",  # Security Group Enumeration

    # --- ACCOUNT PERSISTENCE ---
    "4720",  # Account Created
    "4722",  # Account Enabled
    "4724",  # Password Reset Attempt
    "4726",  # Account Deleted
    "4738",  # Account Changed
    "4740",  # Account Lockout
    "4728",  # Global Group Addition
    "4732",  # Local Group Addition
    "4756",  # Universal Group Addition

    # --- AUTH PROTOCOLS ---
    "4776",  # NTLM SAM Database Auth
    "4768",  # Kerberos TGT Granted
    "4769",  # Kerberos Service Ticket
    "4771",  # Kerberos Pre-Auth Fail

    # --- LOGON SESSION TRACKING ---
    "4800",  # Workstation Locked
    "4801",  # Workstation Unlocked

    # --- LATERAL MOVEMENT / SHARE & OBJECT ACCESS ---
    "5140",  # Network Share Access
    "5145",  # Detailed Share Access
    "4663",  # Attempt to Access Object (File/Directory Read)
    "4656",  # Handle Requested to Object


    # --- PROCESS EXECUTION ---
    "4688",  # New Process Created
    "1",     # Sysmon Process Create

    # --- PSEXEC / SERVICE INSTALL ---
    "7045",  # New Service Installation (System)
    "4697",  # New Service Installation (Security)
    "7034",  # Service Crash
    "7035",  # Service Start/Stop Control
    "7040",  # Service Startup Type Modified

    # --- WMI ---
    "5861",  # Permanent WMI Event Consumer
    "5859",  # WMI Filter/Trigger
    "5858",  # WMI Query Errors
    "5857",  # wmiprvse.exe execution

    # --- POWERSHELL / WINRM ---
    "4104",  # Script Block Logging
    "4103",  # Module/Pipeline Output
    "6",     # WSMan Init (WinRM)
    "8",     # WinRM Session
    "15",    # WinRM Session
    "16",    # WinRM Session
    "33",    # WinRM Session Closure
    "91",    # WinRM Session Creation
    "168",   # WinRM Authenticating User
    "400",   # PowerShell ServerRemoteHost
    "403",   # PowerShell ServerRemoteHost

    # --- RDP ---
    "1149",  # TerminalService-RemoteConnectionManager
    "131",   # RDPCoreTS
    "98",    # RDPCoreTS
    "21",    # LocalSessionManager (RDP Session Logon)
    "22",    # LocalSessionManager (RDP Shell Start / Sysmon DNS Query)
    "23",    # LocalSessionManager (RDP Session Logoff)
    "24",    # LocalSessionManager (RDP Session Disconnected)
    "25",    # LocalSessionManager (RDP Session Reconnected)
    "41",    # LocalSessionManager
    "4778",  # Session Reconnected
    "4779",  # Session Disconnected
    "1024",  # RDPClient Dest Hostname
    "1102",  # Audit Log Cleared / RDP Dest IP

    # --- SCHEDULED TASKS ---
    "4698",  # Task Created
    "4699",  # Task Deleted
    "4700",  # Task Enabled
    "4701",  # Task Disabled
    "4702",  # Task Updated
    "106",   # Task Created (Operational)
    "140",   # Task Updated (Operational)
    "141",   # Task Deleted (Operational)
    "200",   # Task Executed (Operational)
    "201",   # Task Executed (Operational)

    # --- LOG CLEARING / ANTI-FORENSICS ---
    "104",   # Non-security Log Cleared

    # --- APPLICATION CRASHES / MEMORY ---
    "1000",  # WER Application Error
    "1001",  # WER Crash Report
    "1002",  # WER App Hang

    # --- SMB CLIENT ERRORS ---
    "31001", # SmbClient Failed Connection

    # --- DNS TUNNELING & NETWORK TELEMETRY ---
    "22",    # Sysmon DNS Query
    "3",     # Sysmon Network Connection Initiated
    "3006",  # DNS Client Operational Query
    "3008",  # DNS Client Operational Response
    "1014",  # DNS Name Resolution Timeout / Failure
}

# ==========================================
# BASELINE THREAT KEYWORDS — HARDCODED SAFETY NET
# Comprehensive keywords from Knowledge.yaml that are NOT executables.
# ==========================================
BASELINE_THREAT_KEYWORDS = [
    # --- Object Access & Session Correlation Indicators ---
    "TargetLogonId", "SubjectLogonId", "%%4416", "ReadData", "ListDirectory",

    # --- DNS Tunneling & Exfiltration Indicators ---
    "dnscat", "dnscat2", "iodine", "dns2tcp", "tunnelshell", "split-dns",
    "cobaltstrike.dns", "txt-tunnel", "QueryName", "QueryType", "QueryStatus",
    "TYPE_TXT", "TYPE_CNAME", "TYPE_NULL", "TYPE_MX", "TYPE_SRV",

    # --- Tools & Attack Frameworks ---
    "mimikatz", "cobaltstrike", "bloodhound", "psexec", "PSEXESVC",
    "malfind", "ldrmodules",

    # --- Suspicious Commands & Flags ---
    "-enc", "-nop", "-noni", "-Exec Bypass", "EncodedCommand",
    "-w Hidden", "Invoke-Expression", "IEX",
    "New-Object System.Net.WebClient",
    "wmic process call create",
    "net use", "net1.exe",
    "Clear-EventLog", "wevtutil cl",
    "wmic shadowcopy delete",

    # --- Admin Shares & Lateral Movement Indicators ---
    "C$", "ADMIN$", "IPC$",

    # --- Privilege Tokens ---
    "SeTakeOwnership", "SeDebug", "SeImpersonate",

    # --- WMI Persistence Keywords ---
    "ActiveScript", "scrcons", "wbemcons", "ActiveXObject",
    "CommandLine",

    # --- Anti-Forensics Indicators ---
    "Base64", "$UsnJrnl", "$STANDARD_INFORMATION", "$FILE_NAME",
    "DataOverwrite", "SDelete", "BleachBit", "Eraser", "Cipher",
    "ALTERNATE_DATA_STREAMS",

    # --- Authentication Indicators ---
    "C0000064",  # Bad password / unknown user failure code
    "ANONYMOUS_LOGON",
    "MountPoints2",

    # --- Registry Persistence ---
    "RunOnce", "Userinit", "TaskCache",
    "EulaAccepted",
    "CurrentControlSet\\Services",

    # --- Standard CLI Tools (used in attacks) ---
    "vssadmin", "certutil", "schtasks", "bitsadmin",
]

# ==========================================
# SOURCE TYPES WITH WIDER CONTEXT WINDOW
# Non-EVTX artifacts get N-2 through N+2 context (wider than EVTX's N-1/N+1)
# because filesystem artifacts have less chronological density.
# ==========================================
WIDER_CONTEXT_SOURCES = {'mft', 'lnk', 'prefetch', 'registry', 'amcache', 'jumplist', 'shimcache', 'shellbags'}

# Sources that should never be filtered under any circumstances to guarantee 100% zero-data-loss evidence ingestion
# By user request: ALL evidence sources are now subjected to the YARA & Sigma pre-filter to massively reduce Database size and speed up processing.
NEVER_FILTER_SOURCES = set()

def _detect_source_type(df):
    """Detect the forensic source type from column signatures.
    Returns the artifact category string (e.g., 'mft', 'evtx') or None if unknown."""
    from core.ingestion import source_mappings, SOURCE_CATEGORY
    for source, headers in source_mappings.items():
        if all(h in df.columns for h in headers):
            return SOURCE_CATEGORY.get(source, source)
    return None


def build_threat_patterns(playbook_dir=None, case_context=None):
    """
    Parses all Knowledge.yaml/playbook files AND YARA rule string patterns
    to build a comprehensive master regex for the Pre-Filter Engine.
    
    Returns a compiled, highly optimized OR-regex pattern.
    
    The regex engine handles five extraction strategies:
      1. EID:XXXX patterns (e.g., "EID:4624", "EID: 4624")
      2. EIDs:XXXX patterns with ranges (e.g., "EIDs:1000-1002")
      3. Executable names (e.g., "psexec.exe", "wmiprvse.exe")
      4. YARA string patterns (file paths, malware names, LOLBins, hashes)
      5. Investigator Case Context (Hostnames, IPs, Usernames)
    """
    if playbook_dir is None:
        playbook_dir = os.path.join(os.getcwd(), "playbooks")
        
    extracted_eids = set(BASELINE_SAFE_EVENT_IDS)
    extracted_keywords = set([k.lower() for k in BASELINE_THREAT_KEYWORDS])
    
    # --- PHASE 1: Dynamic Playbook Indicator Extraction ---
    try:
        from core.rule_indexer import extract_playbook_indicators
        playbook_data = extract_playbook_indicators(playbook_dir)
        extracted_eids.update(playbook_data.get("event_ids", set()))
        extracted_keywords.update(playbook_data.get("keywords", set()))
        print(f"[Pre-Filter] ✅ Phase 1: Dynamic Playbook Extractor injected {len(playbook_data.get('event_ids', set()))} EIDs and {len(playbook_data.get('keywords', set()))} terms from playbooks/.")
    except Exception as pb_err:
        print(f"[Pre-Filter] Warning: Playbook extraction error: {pb_err}")
    
    # --- PHASE 2: Extract YARA string patterns ---
    try:
        from core.rule_indexer import extract_yara_strings
        yara_patterns = extract_yara_strings()
        extracted_keywords.update(yara_patterns)
        print(f"[Pre-Filter] ✅ Phase 2: Injected {len(yara_patterns)} YARA-derived patterns into the master regex.")
    except ImportError:
        print("[Pre-Filter] ⚠️ Phase 2: extract_yara_strings() not available in rule_indexer. YARA patterns skipped.")
    except Exception as e:
        print(f"[Pre-Filter] ⚠️ Phase 2: YARA string extraction failed (non-fatal): {e}")

    # --- PHASE 3: Extract Sigma Event IDs from detection blocks ---
    try:
        from core.rule_indexer import extract_sigma_event_ids
        sigma_eids = extract_sigma_event_ids()
        new_sigma_eids = sigma_eids - extracted_eids
        extracted_eids.update(sigma_eids)
        print(f"[Pre-Filter] ✅ Phase 3: Injected {len(new_sigma_eids)} new Sigma-derived Event IDs (total now: {len(extracted_eids)}).")
    except ImportError:
        print("[Pre-Filter] ⚠️ Phase 3: extract_sigma_event_ids() not available in rule_indexer. Sigma EIDs skipped.")
    except Exception as e:
        print(f"[Pre-Filter] ⚠️ Phase 3: Sigma Event ID extraction failed (non-fatal): {e}")

    # --- PHASE 4: Inject Investigator Case Context (Ultimate Priority) ---
    if case_context:
        stop_words = {"target", "host", "user", "suspect", "incident", "response", "ticket", "malicious", "execution", "via", "downloading", "payload", "this", "that", "from", "with"}
        context_words = re.split(r'[^a-zA-Z0-9\.\-\_]', case_context)
        injected = 0
        for w in context_words:
            w_lower = w.lower().strip()
            if len(w_lower) >= 4 and w_lower not in stop_words:
                extracted_keywords.add(w_lower)
                injected += 1
        if injected > 0:
            print(f"[Pre-Filter] ✅ Phase 4: Injected {injected} critical context IOCs (Hostnames/IPs/Users) from Investigator Notes.")
                    
    # Build a massive, fast OR-regex
    # Event IDs require word boundaries so "104" doesn't match "10452"
    eid_pattern = r'\b(?:' + '|'.join(sorted(extracted_eids, key=lambda x: -len(x))) + r')\b'
    
    # Escape keywords so special chars like '.', '$', '\' are literal
    # Sort longest-first so "cmd.exe /c" matches before "cmd.exe"
    sorted_keywords = sorted(extracted_keywords, key=len, reverse=True)
    escaped_keywords = [re.escape(k) for k in sorted_keywords]
    kw_pattern = r'(?:' + '|'.join(escaped_keywords) + r')'
    
    # Combine both patterns
    master_pattern_str = f"({eid_pattern}|{kw_pattern})"
    
    print(f"[Pre-Filter] Engine compiled. Tracking {len(extracted_eids)} Event IDs and {len(extracted_keywords)} Keywords (Knowledge.yaml + YARA + Sigma).")
    
    # Compile with IGNORECASE
    return re.compile(master_pattern_str, re.IGNORECASE)
