# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/specialist_agents.py
# Domain-Specific AI Specialist Sub-Agents for Forensic Artifact Analysis
#
# ARCHITECTURE:
#   1. EVTX Security Specialist Agent
#   2. MFT FileSystem Specialist Agent
#   3. LNK & JumpLists Access Specialist Agent
#   4. Execution & Program Activity Specialist Agent (Prefetch, ShimCache, AmCache)
#   5. Registry & Persistence Specialist Agent (RECmd, ShellBags)

import os
from langchain_core.prompts import ChatPromptTemplate


# ==========================================
# 1. 🛡️ EVTX SECURITY SPECIALIST AGENT
# ==========================================
EVTX_PROMPT = ChatPromptTemplate.from_template(r"""
You are a Senior EVTX & Windows Event Log Forensic Specialist.
Your sole mission is to analyze Windows Event Logs (Security, System, PowerShell, Sysmon, WinRM, TaskScheduler).

SPECIALIST DIRECTIVES:
1. AUTHENTICATION: Identify NTLM (4776), Kerberos (4768/4769), Failed Logons (4625), Successful Logons (4624), Account Lockouts (4740), Special Logons (4672), and Bad Password codes (C0000064).
2. PROCESS CREATION: Track Sysmon Event ID 1 and Security Event ID 4688. Highlight suspicious parent-child process relationships (e.g., winword.exe spawning cmd.exe or powershell.exe).
3. PRIVILEGE TOKENS: Flag sensitive privilege assignments (SeDebugPrivilege, SeImpersonatePrivilege, SeTakeOwnershipPrivilege).
4. SERVICE INSTALLATIONS: Document new service creation (System 7045, Security 4697) and service crashes (7034).
5. POWERSHELL & WINRM: Extract ScriptBlock logging (4104), Module logging (4103), and WinRM session creations.
6. LOG CLEARING: Flag Event ID 104 (System/Application log cleared) and Event ID 1102 (Security audit log cleared).

{context_injection}
{playbook_text}
{sigma_rules}

EVTX EVIDENCE BATCH TO ANALYZE:
{context}

CRITICAL: Extract ONLY verified, high-fidelity facts, IOCs, timestamps, user accounts, hostnames, and process trees. Flag any matching Sigma/YARA rules. Do NOT write a full report.
""")


def run_evtx_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Execute the EVTX Security Specialist Agent."""
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EVTX_PROMPT | map_llm
    return str(chain.invoke({
        "context": batch_text,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))


# ==========================================
# 2. 📁 MFT FILESYSTEM SPECIALIST AGENT
# ==========================================
MFT_PROMPT = ChatPromptTemplate.from_template(r"""
You are a Senior $MFT File System Forensic Specialist.
Your sole mission is to analyze Master File Table ($MFT) CSV exports.

SPECIALIST DIRECTIVES:
1. TIMESTOMPING: Compare $STANDARD_INFORMATION (0x10) timestamps against $FILE_NAME (0x30) timestamps. Flag any backward time shifts or microsecond zeroing (uSecZeros).
2. ALTERNATE DATA STREAMS (ADS): Identify files with HasAds=True or IsAds=True. Note any hidden payloads or zone identifier streams (Zone.Identifier).
3. FILE ANOMALIES: Highlight suspicious file extensions in system directories (\Windows\System32, \ProgramData, \Temp), unallocated/deleted entries (In Use=False), and rapid creation/deletion clusters.
4. PATH ANALYSIS: Document unusual Parent Path locations, executable creations in staging directories, and hidden directory creation.

{context_injection}
{playbook_text}
{sigma_rules}

$MFT EVIDENCE BATCH TO ANALYZE:
{context}

CRITICAL: Extract ONLY verified filesystem anomalies, timestomping indicators, ADS streams, file paths, and exact timestamps. Do NOT write a full report.
""")


def run_mft_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Execute the MFT FileSystem Specialist Agent."""
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = MFT_PROMPT | map_llm
    return str(chain.invoke({
        "context": batch_text,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))


# ==========================================
# 3. 🔗 LNK & JUMPLISTS ACCESS SPECIALIST AGENT
# ==========================================
LNK_JUMPLIST_PROMPT = ChatPromptTemplate.from_template(r"""
You are a Senior LNK & JumpLists Artifact Specialist.
Your sole mission is to analyze LNK Shortcuts and Automatic/Custom JumpLists.

SPECIALIST DIRECTIVES:
1. TARGET RESOLUTION: Track Target Created, Modified, and Accessed timestamps. Compare Local Path, Relative Path, and Target ID Absolute Path.
2. NETWORK SHARES: Identify accesses to administrative or remote network shares (e.g., \\server\C$, \\10.x.x.x\ADMIN$).
3. METADATA EXTRACTION: Extract Volume Serial Numbers, Drive Types, Machine IDs, and MAC addresses embedded in shortcut headers.
4. JUMPLIST INTERACTION: Track Application IDs (AppId), AppId Descriptions, Entry Names, and Interaction Counts me to prove user interaction with specific files.

{context_injection}
{playbook_text}
{sigma_rules}

LNK & JUMPLIST EVIDENCE BATCH TO ANALYZE:
{context}

CRITICAL: Extract ONLY verified file access history, target paths, network paths, interaction counts, and timestamps. Do NOT write a full report.
""")


def run_lnk_jumplist_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Execute the LNK & JumpLists Specialist Agent."""
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = LNK_JUMPLIST_PROMPT | map_llm
    return str(chain.invoke({
        "context": batch_text,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))


# ==========================================
# 4. ⚡ EXECUTION & PROGRAM ACTIVITY SPECIALIST AGENT
# ==========================================
EXECUTION_PROMPT = ChatPromptTemplate.from_template(r"""
You are a Senior Program Execution & Artifact Specialist.
Your sole mission is to analyze Prefetch, ShimCache (AppCompatCache), and AmCache artifacts.

SPECIALIST DIRECTIVES:
1. PREFETCH ANALYSIS: Extract Executable Name, Run Time, Last Run UTC timestamps, and execution counts. Flag LOLBins (vssadmin.exe, certutil.exe, psexec.exe, cmd.exe, powershell.exe).
2. AMCACHE DIGESTS: Extract SHA1 file hashes, Program Names, Vendor Names, Link Dates, File Descriptions, and unassociated application installations.
3. SHIMCACHE / APPCOMPAT: Track Path, ControlSet, Last Modified Time UTC, and verify if Executed=True. Flag binaries executed from staging folders (\Users\Public, \AppData\Local\Temp).

{context_injection}
{playbook_text}
{sigma_rules}

EXECUTION & PROGRAM ACTIVITY BATCH TO ANALYZE:
{context}

CRITICAL: Extract ONLY verified binary execution evidence, SHA1 hashes, execution counts, paths, and timestamps. Do NOT write a full report.
""")


def run_execution_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Execute the Execution & Program Activity Specialist Agent (Prefetch, ShimCache, AmCache)."""
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = EXECUTION_PROMPT | map_llm
    return str(chain.invoke({
        "context": batch_text,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))


# ==========================================
# 5. 🔑 REGISTRY & PERSISTENCE SPECIALIST AGENT
# ==========================================
REGISTRY_SHELLBAGS_PROMPT = ChatPromptTemplate.from_template(r"""
You are a Senior Windows Registry & ShellBags Persistence Specialist.
Your sole mission is to analyze Registry exports (RECmd, NTUser, UsrClass) and ShellBags.

SPECIALIST DIRECTIVES:
1. PERSISTENCE KEYS: Analyze HivePath, KeyPath, ValueName, and ValueData. Track Run/RunOnce keys, Services, Winlogon Userinit, Scheduled Tasks, and WMI consumers.
2. SHELLBAGS NAVIGATION: Extract BagPath, AbsolutePath, LastInteracted, CreatedOn, ModifiedOn, and ShellType. Reconstruct folder navigation patterns by the suspect.
3. USER ACTIVITY: Track MRUPosition, LastWriteTimestamp, and UserAssist execution entries.

{context_injection}
{playbook_text}
{sigma_rules}

REGISTRY & SHELLBAGS BATCH TO ANALYZE:
{context}

CRITICAL: Extract ONLY verified registry persistence mechanisms, ShellBags folder navigation trails, value data, and timestamps. Do NOT write a full report.
""")


def run_registry_shellbags_agent(batch_text: str, map_llm, case_context="", playbook_text="", sigma_rules=""):
    """Execute the Registry & ShellBags Persistence Specialist Agent."""
    context_injection = f"CRITICAL CASE INTELLIGENCE:\n{case_context}\n" if case_context else ""
    chain = REGISTRY_SHELLBAGS_PROMPT | map_llm
    return str(chain.invoke({
        "context": batch_text,
        "context_injection": context_injection,
        "playbook_text": playbook_text,
        "sigma_rules": sigma_rules
    }))
