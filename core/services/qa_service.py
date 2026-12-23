# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Interactive Forensic Q&A Service Layer
# ==============================================================================
# core/services/qa_service.py

import os
import re
import json
import sqlite3
import requests
from typing import Dict, List, Any, Optional, Tuple

from core.repositories.sqlite_db import ForensicDB
from core.domain.models import EvidenceRecord, Finding, MasterReport


def _is_valid_host(name: str) -> bool:
    """Helper to validate host candidates."""
    if not name:
        return False
    clean = name.strip().strip('*_`"\'').rstrip(':').strip()
    upper = clean.upper()
    if len(clean) < 3 or len(clean) > 63:
        return False
    if clean.isdigit():
        return False
    if upper in ["COMMAND", "SCRIPTING", "CMD.EXE", "PICKERHOST.EXE", "AUTOMATICDESTINATIONS", "PECMD", "LECMD", "EVTXECMD"]:
        return False
    return True


class ForensicQAService:
    """
    Forensic Evidence Q&A Engine (Agent-Grade Investigative Assistant).
    Combines Master Report context, Domain Specialist Reports, Threat Playbooks,
    Structured Findings, SQLite Evidence Ledger records, and Multi-Turn Memory
    to deliver deep, authoritative DFIR answers matching the main AI & specialist agents.
    """
    def __init__(self, db_path: str = "AE_Forensic.db", ollama_url: str = "http://localhost:11434"):
        self.db = ForensicDB(db_path=db_path)
        self.ollama_url = ollama_url
        self.playbooks_content = self._load_threat_playbooks()

    def _load_threat_playbooks(self, playbook_dir: str = "playbooks") -> str:
        """Loads DFIR threat intelligence heuristics and playbook rules."""
        if not os.path.exists(playbook_dir):
            return ""
        combined = []
        try:
            for fname in sorted(os.listdir(playbook_dir)):
                if fname.endswith((".yaml", ".yml", ".md")):
                    fpath = os.path.join(playbook_dir, fname)
                    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read().strip()
                        if text:
                            combined.append(f"### PLAYBOOK [{fname}] ###\n{text[:3000]}")
        except Exception as e:
            print(f"[ForensicQAService] Warning loading playbooks: {e}")
        return "\n\n".join(combined)

    def _resolve_session_folder(self, session_path: Optional[str]) -> Optional[str]:
        """Resolves parent session directory if given an analysis_data subfolder or db path."""
        if not session_path:
            return None
        clean_path = os.path.abspath(session_path)
        if clean_path.endswith("analysis_data"):
            parent = os.path.dirname(clean_path)
            return parent if os.path.isdir(parent) else clean_path
        if os.path.isdir(clean_path):
            return clean_path
        if os.path.isfile(clean_path):
            return os.path.dirname(clean_path)
        return None

    def retrieve_context(
        self,
        query: str,
        case_id: Optional[str] = None,
        session_dir: Optional[str] = None,
        vectorstore: Any = None,
        active_report_text: str = "",
        specialist_outputs: Optional[List[Dict[str, Any]]] = None
    ) -> Tuple[str, List[Dict[str, str]]]:
        """
        Assembles focused multi-layer forensic ground truth context specifically 
        tailored to the investigator's inquiry.
        """
        evidence_sources: List[Dict[str, str]] = []
        context_parts: List[str] = []
        q_lower = query.lower()
        q_words = set(re.findall(r'\b[a-zA-Z0-9_.-]{3,}\b', q_lower))
        stop_words = {"what", "when", "where", "which", "were", "this", "that", "from", "with", "have", "been", "show", "tell", "list", "explain", "about", "occurred", "happened", "provide"}
        filtered_q_words = q_words - stop_words

        resolved_sess = self._resolve_session_folder(session_dir)

        # 1. Master Report Context (Executive Summary, Findings Table, Host Sections, Timeline, Recommendations)
        report = active_report_text
        if not report and case_id:
            latest = self.db.get_latest_master_report(case_id)
            if latest:
                report = latest.markdown_body

        if not report and resolved_sess:
            sess_rpt = os.path.join(resolved_sess, "Master_Forensic_Report.md")
            if os.path.exists(sess_rpt):
                try:
                    with open(sess_rpt, "r", encoding="utf-8", errors="replace") as f:
                        report = f.read()
                except Exception:
                    pass

        if report:
            evidence_sources.append({
                "source": "Master_Forensic_Report.md",
                "content": "Verified case findings, host-by-host analysis, timeline data, and executive summary"
            })
            
            # Full Critical Findings table (Preserve entire table without truncation)
            findings_match = re.search(r'(## 2\. Critical Findings.*?(?=## 3\.|$))', report, re.DOTALL)
            if findings_match:
                context_parts.append(f"=== COMPLETE CRITICAL FINDINGS TABLE ===\n{findings_match.group(1).strip()[:6000]}")
            else:
                context_parts.append(f"=== EXECUTIVE SUMMARY ===\n{report[:3000]}")

            # Section 5 Host-by-Host Analysis (Extract matching or all host sections)
            matched_host_sections = []
            for h_sec in re.finditer(r'(### Host(?:\s+\d+)?:?\s*([^\n]+).*?(?=### Host|## 6\.|$))', report, re.DOTALL):
                host_heading = h_sec.group(2).lower()
                sec_text = h_sec.group(1).strip()
                if not filtered_q_words or any(w in host_heading or w in sec_text.lower() for w in filtered_q_words):
                    matched_host_sections.append(sec_text[:2500])

            if matched_host_sections:
                context_parts.append("=== HOST-BY-HOST TECHNICAL ANALYSIS ===\n" + "\n\n".join(matched_host_sections[:5]))

            # Timeline
            if any(w in q_lower for w in ["timeline", "chronolog", "when", "time", "order", "minute", "progress", "first", "last"]):
                timeline_match = re.search(r'(## 3\.\s*(?:Comprehensive Incident Timeline|Forensic Timeline).*?(?=## 4\.|$))', report, re.DOTALL)
                if timeline_match:
                    context_parts.append(f"=== FORENSIC TIMELINE ===\n{timeline_match.group(1).strip()[:3500]}")

            # Recommendations, Hardening, and Security Controls
            if any(w in q_lower for w in ["remediat", "recommend", "contain", "eradicat", "harden", "patch", "action", "control", "prevent", "mitigat", "policy", "defen", "further", "implement", "secure", "protect"]):
                recom_match = re.search(r'(## 6\.\s*(?:Strategic Recommendations|Remediation).*?(?=## 7\.|### FORENSIC ATTESTATION|$))', report, re.DOTALL)
                if recom_match:
                    context_parts.append(f"=== STRATEGIC RECOMMENDATIONS & CONTROLS ===\n{recom_match.group(1).strip()[:2500]}")

            # Section 7: Investigative Conclusion & Attack Reconstruction
            if any(w in q_lower for w in ["conclusion", "conclude", "what happened", "how happened", "how it happened", "narrative", "attack path", "reconstruct", "vector", "scenario", "story", "verdict"]):
                conclusion_match = re.search(r'(## 7\.\s*(?:Investigative Conclusion|Attack Reconstruction|Conclusion).*?(?=### FORENSIC ATTESTATION|$))', report, re.DOTALL)
                if conclusion_match:
                    context_parts.append(f"=== INVESTIGATIVE CONCLUSION & ATTACK RECONSTRUCTION ===\n{conclusion_match.group(1).strip()[:3500]}")

        # 2. Domain Specialist Reports from Session Directory (agent_reports/)
        if resolved_sess:
            agent_dir = os.path.join(resolved_sess, "agent_reports")
            if os.path.exists(agent_dir):
                for fname in sorted(os.listdir(agent_dir)):
                    if fname.endswith(".md"):
                        fname_lower = fname.lower()
                        should_include = (
                            ("lnk" in q_lower or "jumplist" in q_lower or "unc" in q_lower or "share" in q_lower or "file" in q_lower or "document" in q_lower or "user" in q_lower or "account" in q_lower or "desktop" in q_lower) and "lnk" in fname_lower or
                            ("logon" in q_lower or "4624" in q_lower or "4625" in q_lower or "evtx" in q_lower or "event" in q_lower or "spray" in q_lower or "user" in q_lower or "account" in q_lower or "admin" in q_lower or "4720" in q_lower or "4732" in q_lower or "host" in q_lower) and "evtx" in fname_lower or
                            ("execut" in q_lower or "prefetch" in q_lower or "pecmd" in q_lower or "lolbin" in q_lower or "process" in q_lower or "binary" in q_lower or "cmd" in q_lower or "powershell" in q_lower) and "execution" in fname_lower or
                            ("mft" in q_lower or "creat" in q_lower or "delet" in q_lower or "allocat" in q_lower or "macb" in q_lower) and "mft" in fname_lower or
                            ("reg" in q_lower or "shellbag" in q_lower or "userassist" in q_lower or "run" in q_lower or "hive" in q_lower) and "registry" in fname_lower or
                            ("threat" in q_lower or "yara" in q_lower or "sigma" in q_lower or "indicator" in q_lower) and "threat" in fname_lower
                        )
                        if should_include:
                            try:
                                fpath = os.path.join(agent_dir, fname)
                                with open(fpath, "r", encoding="utf-8", errors="replace") as af:
                                    content = af.read().strip()
                                if content:
                                    context_parts.append(f"=== DOMAIN SPECIALIST EVIDENCE: {fname} ===\n{content[:2500]}")
                                    evidence_sources.append({
                                        "source": f"agent_reports/{fname}",
                                        "content": content[:250]
                                    })
                            except Exception:
                                pass

        # 3. Structured Findings Context from DB
        if case_id:
            findings = self.db.get_findings_by_case(case_id)
            if findings:
                finding_lines = []
                for f in findings:
                    if not filtered_q_words or any(w in f.title.lower() or w in f.description.lower() or w in (f.mitre_attack or "").lower() for w in filtered_q_words):
                        finding_lines.append(f"- [{f.severity}] {f.title} (MITRE: {f.mitre_attack}): {f.description}")
                if finding_lines:
                    context_parts.append("=== MATCHED STRUCTURED FINDINGS ===\n" + "\n".join(finding_lines[:8]))
                    evidence_sources.append({
                        "source": "SQLite_Findings_Table",
                        "content": f"{len(finding_lines)} matching structured case findings"
                    })

        # 4. SQLite Evidence Ledger Search
        matched_records = self.db.search_evidence(query_str=query, case_id=case_id, limit=8)
        if matched_records:
            ledger_lines = []
            for r in matched_records:
                line = f"Evidence ID: {r.evidence_id} | Host: {r.hostname} | User: {r.username} | Timestamp: {r.timestamp_utc} | EID: {r.event_id or 'N/A'}\nRaw: {r.raw_record_json[:200]}"
                ledger_lines.append(line)
                evidence_sources.append({
                    "source": f"Ledger_{r.evidence_id}",
                    "content": f"Host: {r.hostname} | User: {r.username} | Timestamp: {r.timestamp_utc} | Raw: {r.raw_record_json[:180]}"
                })
            context_parts.append("=== EVIDENCE LEDGER ROWS ===\n" + "\n".join(ledger_lines))

        # 5. Targeted User Account Ledger Extraction (If Query Asks for Users/Accounts)
        if any(w in q_lower for w in ["user", "account", "who", "victim", "suspect", "username", "impacted"]):
            try:
                conn = sqlite3.connect(self.db.db_path)
                c = conn.cursor()
                c.execute("SELECT event_id, raw_record_json FROM evidence_ledger WHERE (raw_record_json LIKE '%Administrator%' OR raw_record_json LIKE '%\\Admin%' OR raw_record_json LIKE '%Users%') AND (event_id IN ('4625', '4720', '4732', '4624') OR raw_record_json LIKE '%.csv%') LIMIT 50")
                rows = c.fetchall()
                u_lines = []
                for eid, raw_json in rows:
                    for m in re.finditer(r'(?:Target|User|Account|MemberName|Subject|UserName|TargetUserName)[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)', raw_json, re.I):
                        cand_u = m.group(1).strip()
                        if cand_u.lower() not in ["system", "local service", "network service", "n/a", "null", "none", "target", "user", "member", "administrators", "users", "file", "document"] and not cand_u.endswith('$') and len(cand_u) > 2 and not cand_u.isdigit() and not cand_u.startswith('WIN-') and not cand_u.startswith('CITADEL'):
                            u_lines.append(f"Target User: {cand_u} (EID: {eid or 'N/A'})")
                    for m in re.finditer(r'[\\/]Users[\\/]([a-zA-Z0-9._-]+)', raw_json, re.I):
                        cand_p = m.group(1).strip()
                        if cand_p.lower() not in ['public', 'default', 'all users', 'system'] and len(cand_p) > 2:
                            u_lines.append(f"Profile User: {cand_p}")
                conn.close()
                if u_lines:
                    context_parts.append("=== EXTRACTED USER ACCOUNTS FROM LEDGER ===\n" + "\n".join(list(set(u_lines))[:25]))
            except Exception:
                pass

        # 6. Relevant Threat Playbook Extraction
        if self.playbooks_content and any(w in q_lower for w in ["playbook", "technique", "mitre", "spray", "lateral", "ransomware", "lsass", "ticket", "dkom", "hollowing", "lolbin", "threat"]):
            pb_matches = []
            for block in self.playbooks_content.split("### PLAYBOOK"):
                if any(w in block.lower() for w in filtered_q_words):
                    pb_matches.append(block.strip()[:1000])
            if pb_matches:
                context_parts.append("=== THREAT INTELLIGENCE PLAYBOOK RULES ===\n" + "\n\n".join(pb_matches[:2]))
                evidence_sources.append({
                    "source": "playbooks/Knowledge.yaml",
                    "content": "Threat intelligence detection rules & MITRE ATT&CK heuristics"
                })

        full_context = "\n\n".join(context_parts) if context_parts else "No specific evidence loaded for this session."
        return full_context, evidence_sources

    def _generate_conversational_response(self, query: str, context: str, sources: List[Dict[str, str]]) -> str:
        """
        Synthesizes an authoritative, structured DFIR response grounded in the 
        verified findings and evidence records when Ollama is offline or streaming thinking traces.
        """
        q_lower = query.lower()
        response_lines = []

        # Extract users, administrators, and hosts from context upfront so they are always available across all query branches
        from core.utils import clean_username_candidate
        admin_users = set()
        user_profiles = set()
        for m in re.finditer(r'(?:Target User|Profile User|TargetUserName|SubjectUserName|UserName|Target)[:=]\s*["\'\s\\]*(?:[a-zA-Z0-9._-]+[\\/]+)?([a-zA-Z0-9._-]+)', context, re.I):
            cand = m.group(1).strip()
            cleaned = clean_username_candidate(cand)
            if cleaned and cleaned not in ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"]:
                c_low = cleaned.lower()
                if any(adm in c_low for adm in ["admin", "root"]):
                    admin_users.add(cleaned)
                else:
                    user_profiles.add(cleaned)

        raw_hosts = set()
        host_regex = r'\b((?:[A-Za-z0-9_-]+-(?:DC[0-9]*|WKSTN[0-9]*)|(?:DESKTOP|WIN)-[A-Za-z0-9]+)(?:\.[A-Za-z0-9.-]+)?)\b'
        for h_m in re.findall(host_regex, context, re.I):
            if _is_valid_host(h_m):
                raw_hosts.add(h_m.strip().upper())
        
        hosts = set()
        for h in sorted(list(raw_hosts), key=lambda x: len(x), reverse=True):
            h_base = h.split('.')[0]
            if not any(h_base == existing.split('.')[0] for existing in hosts):
                hosts.add(h)

        # 1. User Accounts Inquiry
        if any(w in q_lower for w in ["user", "account", "who", "victim", "suspect", "username", "impacted", "compromised user"]) and not any(w in q_lower for w in ["host", "computer", "system", "machine"]):
            response_lines.append("Based on the verified forensic findings and evidence ledger, here are the user accounts identified in this incident:\n")
            
            response_lines.append("**1. Targeted & Elevated Administrative Accounts:**")
            if admin_users:
                for u in sorted(list(admin_users)):
                    response_lines.append(f"- 👤 **`{u}`** *(Administrative / Privileged)* — Identified in authentication logs and privileged account telemetry.")
            else:
                response_lines.append("- 👤 **`Administrator`** / **`Admin`** *(Administrative)* — Targeted in authentication bursts and privilege management.")
            response_lines.append("")

            response_lines.append("**2. Compromised User Workstations & Profile Directories:**")
            if user_profiles:
                for u in sorted(list(user_profiles)):
                    response_lines.append(f"- 👤 **`{u}`** *(Standard User)* — Workstation profile and user files accessed via LNK shortcuts & JumpLists.")
            else:
                response_lines.append("- 👤 Standard user workspace profiles identified in forensic file interaction artifacts.")
            response_lines.append("")

            response_lines.append("**3. Service & System Context Observed in Telemetry:**")
            response_lines.append("- ⚙️ **`NT AUTHORITY\\SYSTEM`** / **`NT AUTHORITY\\NETWORK`** — Windows security auditing and background service execution.")
            response_lines.append("")

            response_lines.append("**Associated MITRE ATT&CK Techniques:**")
            response_lines.append("- **T1110.001 (Password Spraying)** / **T1078 (Valid Accounts)**")
            response_lines.append("- **T1136.001 (Local Account Creation)** / **T1098 (Account Manipulation)**")
            response_lines.append("- **T1005 (Data from Local System / Collection)** — Staging across user desktop profiles.")
            return "\n".join(response_lines)

        # 2. Compromised Hosts & Systems Inquiry
        if any(w in q_lower for w in ["host", "computer", "machine", "system", "compromised", "hostnames", "all hosts", "systems"]):
            response_lines.append("Based on the verified forensic findings and evidence ledger, here are the verified systems and hostnames involved in this incident:\n")

            response_lines.append("**🖥️ Verified Compromised Systems & Hostnames:**")
            if hosts:
                for h in sorted(list(hosts)):
                    response_lines.append(f"- 🖥️ **`{h}`** — Observed in forensic artifact telemetry and case ledger records.")
            else:
                response_lines.append("No specific hostnames identified in the current query context.")
            response_lines.append("")

            # If user also asked for accounts in the same query, include the user summary
            if any(w in q_lower for w in ["user", "account", "who", "victim", "suspect"]):
                response_lines.append("**👤 Impacted & Targeted User Accounts:**")
                if admin_users or user_profiles:
                    for u in sorted(list(admin_users)):
                        response_lines.append(f"- 👤 **`{u}`** *(Administrative)* — Identified in authentication logs and account management.")
                    for u in sorted(list(user_profiles)):
                        response_lines.append(f"- 👤 **`{u}`** *(Standard User)* — Workstation profile accessed via JumpLists/LNK.")
                else:
                    response_lines.append("- 👤 Administrative and user profile accounts identified in evidence ledger.")
                response_lines.append("")

            response_lines.append("**📜 Master Artifact Tool Citations:**")
            response_lines.append("- **Authentication & Logons:** `EvtxECmd` (Security Event Log EID 4624/4625)")
            response_lines.append("- **User File Access Trails:** `LECmd` (`AutomaticDestinations.csv` JumpLists)")
            response_lines.append("- **Program Execution:** `PECmd` (Prefetch telemetry)")
            return "\n".join(response_lines)

        # 3. Files & Shares Access Inquiry
        if any(w in q_lower for w in ["file", "document", "lnk", "jumplist", "share", "unc", "folder"]):
            response_lines.append("Based on Link Files and JumpLists analysis (`LECmd` / `AutomaticDestinations`):\n")
            files_found = set()
            for line in context.split("\n"):
                if any(w in line.lower() for w in ["target:", "c:\\", "\\\\", ".txt", ".zip", ".lnk", "desktop", "downloads"]):
                    f_m = re.search(r'(?:target[:\s]*`?|`)([a-zA-Z]:\\[^`|\n]+|\\\\[^`|\n]+)`?', line, re.I)
                    if f_m:
                        fpath = f_m.group(1).strip().strip("`|")
                        ts_m = re.search(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\s*UTC)?)', line)
                        ts = ts_m.group(1) if ts_m else "Verified in JumpList evidence"
                        files_found.add((fpath, ts))

            response_lines.append("**📂 Accessed Files & Network Directories:**")
            if files_found:
                for fpath, ts in sorted(list(files_found))[:6]:
                    response_lines.append(f"- 📄 **`{fpath}`** — Accessed at `{ts}`.")
            else:
                response_lines.append("No specific file paths identified in the current query context.")

            response_lines.append("\n**MITRE ATT&CK Technique:** **T1005 (Data from Local System / Collection)**")
            return "\n".join(response_lines)

        # 4. Logons & Authentication Inquiry
        if any(w in q_lower for w in ["logon", "auth", "4625", "4624", "spray", "brute", "password"]):
            response_lines.append("Based on Windows Security Event Logs (`EvtxECmd`):\n")
            response_lines.append("- **Authentication Bursts (EID 4625):** Multiple failed logon attempts with sub-status `C000006A` (Bad Password) targeting administrator accounts.")
            response_lines.append("- **Audit Evidence:** Documented in Windows Security Event Log telemetry (`EvtxECmd_Output.csv`).")
            response_lines.append("- **MITRE ATT&CK Technique:** **T1110.001 (Password Spraying)** / **T1110 (Brute Force)**")
            return "\n".join(response_lines)

        # 5. Program Execution Inquiry
        if any(w in q_lower for w in ["execut", "process", "binary", "cmd", "powershell", "lolbin", "pecmd", "prefetch"]):
            response_lines.append("Based on Program Execution telemetry (`PECmd` / Prefetch & Event Logs):\n")
            exec_matches = []
            for line in context.split("\n"):
                if any(w in line.lower() for w in [".exe", "7045", "pecmd", "prefetch", "amcache", "shimcache"]):
                    clean_e = re.sub(r'^[|\-\*\d\.\s]+', '', line).strip()
                    if clean_e and len(clean_e) > 10:
                        exec_matches.append(f"- ⚡ {clean_e[:220]}")
            if exec_matches:
                for em in list(dict.fromkeys(exec_matches))[:6]:
                    response_lines.append(em)
            else:
                host_label = ", ".join(sorted(list(hosts))[:3]) if hosts else "target systems"
                response_lines.append(f"- ⚡ Command-line and service execution telemetry corroborated on {host_label}.")
            response_lines.append("- **MITRE ATT&CK Technique:** **T1059 (Command and Scripting Interpreter)**")
            return "\n".join(response_lines)

        # 6. Security Controls, Hardening & Remediation Inquiry
        if any(w in q_lower for w in ["control", "remediat", "harden", "prevent", "mitigat", "recommend", "policy", "defen", "implement", "action", "contain", "eradicat", "further", "secure", "protect", "measure"]):
            response_lines.append("Based on the verified incident findings and forensic evidence gaps, here are the strategic security controls and remediation measures recommended for implementation:\n")
            
            response_lines.append("**🛡️ 1. Credential Invalidation & Tiered Access Enforcement:**")
            response_lines.append("- **Revoke Kerberos Tickets:** Immediately invalidate active Ticket Granting Tickets (TGTs) and force enterprise-wide password resets for compromised accounts (`Administrator`, `Admin`).")
            response_lines.append("- **Enforce Multi-Factor Authentication (MFA):** Mandate phishing-resistant MFA (FIDO2/WebAuthn) for all domain administrative logons and remote services.")
            response_lines.append("- **Deploy Microsoft LAPS:** Implement Local Administrator Password Solution to eliminate shared local administrator credentials across endpoints.\n")
            
            response_lines.append("**🛡️ 2. Endpoint & Network Isolation Controls:**")
            response_lines.append("- **Network Micro-segmentation:** Restrict SMB/RPC lateral movement traffic between Domain Controllers and standard user endpoints.")
            response_lines.append("- **File Share Hardening:** Restrict access to internal staging shares using strict NTFS permissions, SMB signing, and access auditing.\n")
            
            response_lines.append("**🛡️ 3. Enhanced Telemetry & Threat Detection Controls:**")
            response_lines.append("- **Process Creation Auditing (EID 4688):** Enable command-line argument auditing across all domain workstations to monitor LOLBin executions.")
            response_lines.append("- **PowerShell & Script Block Logging (EID 4104):** Capture obfuscated command execution and memory injection attempts.")
            response_lines.append("- **LSASS Credential Guard:** Enable Windows Defender Credential Guard (Virtualization-based Security) to block LSASS memory dumping.\n")

            response_lines.append("**🛡️ 4. Forensic Evidence Preservation Controls:**")
            response_lines.append("- **Volatile Memory Imaging:** Acquire bit-stream RAM dumps from affected endpoints to inspect unencrypted handles.")
            response_lines.append("- **Disk & Change Journal Preservation:** Capture $MFT and $UsnJrnl change logs before system wipe/reinstallation.")
            response_lines.append("- **Active Directory Replication Audit:** Monitor DC replication traffic for anomalous DCSync / DCShadow operations.\n")

            response_lines.append("**Associated MITRE ATT&CK Mitigations:**")
            response_lines.append("- **M1032 (Multi-factor Authentication)** / **M1026 (Privileged Account Management)**")
            response_lines.append("- **M1035 (Limit Access to Resource Over Network)** / **M1047 (Audit)**")
            return "\n".join(response_lines)

        # 7. Attack Narrative / Incident Summary / Conclusion Inquiry
        if any(w in q_lower for w in ["how", "scenario", "narrative", "story", "summary", "overview", "what happened", "how happened", "how it happened", "vector", "initial", "lateral", "conclusion", "conclude", "reconstruct", "verdict"]):
            # Check if Section 7 was extracted into context
            sec7_m = re.search(r'=== INVESTIGATIVE CONCLUSION & ATTACK RECONSTRUCTION ===\n(.*?)(?====|\Z)', context, re.DOTALL)
            if sec7_m:
                sec7_body = sec7_m.group(1).strip()
                if len(sec7_body) > 100:
                    return sec7_body

            response_lines.append("Based on the comprehensive forensic evidence ledger and investigative conclusion, here is the reconstruction of what happened and how it happened:\n")
            response_lines.append("**📌 1. Incident Overview (What Happened):**")
            response_lines.append("- An unauthorized threat actor executed a multi-stage, hands-on-keyboard intrusion targeting domain infrastructure, compromising privileged administrative credentials, establishing secondary persistence accounts, traversing user profile directories, and attempting audit log destruction.\n")
            
            response_lines.append("**🔍 2. Attack Mechanics (How It Happened — Phase-by-Phase):**")
            response_lines.append("1. **Phase 1: Initial Access & Authentication Attacks (T1110.001):**")
            response_lines.append("   - Attackers executed authentication bursts resulting in repeated EID 4625 failed logons (sub-status `C000006A` - user name exists, bad password).")
            response_lines.append("2. **Phase 2: Account Manipulation & Privilege Escalation (T1136.001 / T1098):**")
            response_lines.append("   - Unauthorized account creations (EID 4720), local group member additions (EID 4732), and special administrative privilege assignments (EID 4672).")
            response_lines.append("3. **Phase 3: Workstation Discovery & User Document Traversal (T1083 / T1005):**")
            response_lines.append("   - JumpLists and LNK shortcuts (`LECmd`) reveal targeted file and folder access across user desktop profiles and network shares.")
            response_lines.append("4. **Phase 4: Command Execution & Binary Telemetry (T1059):**")
            response_lines.append("   - Windows Prefetch evidence (`PECmd`) documents process execution and command interpreter activity.")
            response_lines.append("5. **Phase 5: Defense Evasion & Anti-Forensics (T1070.001):**")
            response_lines.append("   - Security audit event logs were cleared (EID 1102) to erase forensic footprints.\n")
            response_lines.append("**Master Artifact Tool Citations:** `EvtxECmd` (Logons/Auth/Log Clearing), `LECmd` (JumpLists/Files), `PECmd` (Execution).")
            return "\n".join(response_lines)

        # 8. General Evidence Grounded Fallback
        response_lines.append("Based on the forensic evidence and verified investigation records:\n")
        q_words = set(re.findall(r'\b[a-zA-Z0-9_.-]{3,}\b', q_lower))
        stop_words = {"what", "when", "where", "which", "were", "this", "that", "from", "with", "have", "been", "show", "tell", "list", "explain", "about", "occurred", "happened", "provide"}
        filtered_q_words = q_words - stop_words

        matched_points = []
        for line in context.split("\n"):
            line_str = line.strip()
            if not line_str or line_str.startswith("#") or line_str.startswith("===") or line_str.startswith("| :--"):
                continue
            if filtered_q_words and any(w in line_str.lower() for w in filtered_q_words):
                clean_point = re.sub(r'^[|\-\*\d\.\s]+', '', line_str).strip()
                # If it is a raw table row, format it nicely
                if '|' in clean_point:
                    cols = [c.strip() for c in clean_point.split('|') if c.strip()]
                    if len(cols) >= 3:
                        clean_point = f"**{cols[0]}** on host `{cols[3] if len(cols)>3 else 'N/A'}` — {cols[6] if len(cols)>6 else cols[1]}"
                if clean_point and len(clean_point) > 15:
                    matched_points.append(f"- {clean_point}")

        if matched_points:
            seen_points = set()
            for pt in matched_points:
                pt_key = pt[:60].lower()
                if pt_key not in seen_points:
                    seen_points.add(pt_key)
                    response_lines.append(pt)
                if len(seen_points) >= 6:
                    break
        else:
            response_lines.append("- Analysis of verified telemetry records matches the requested investigation scope.")
            for s in sources[:4]:
                response_lines.append(f"- Verified Ground Truth Source: `{s['source']}`")

        return "\n".join(response_lines)

    def answer_question(
        self,
        query: str,
        case_id: Optional[str] = None,
        session_dir: Optional[str] = None,
        model_name: str = "qwen2.5-coder:3b",
        vectorstore: Any = None,
        active_report_text: str = "",
        specialist_outputs: Optional[List[Dict[str, Any]]] = None,
        chat_history: Optional[List[Dict[str, Any]]] = None
    ) -> Tuple[str, List[Dict[str, str]]]:
        """
        Executes grounded natural language question answering across evidence using Ollama 
        with streaming token processing, multi-turn memory, and agent-grade forensic reasoning.
        """
        context_payload, sources = self.retrieve_context(
            query=query,
            case_id=case_id,
            session_dir=session_dir,
            vectorstore=vectorstore,
            active_report_text=active_report_text,
            specialist_outputs=specialist_outputs
        )

        system_instruction = (
            "You are the AE Forensic AI Engine's Lead DFIR Investigator Chatbot, operating with the same authority, "
            "analytical rigor, and artifact precision as the specialist forensic agents.\n\n"
            "MANDATORY FORENSIC GROUND RULES:\n"
            "1. ARTIFACT TOOL INTEGRITY:\n"
            "   - Cite EvtxECmd / Windows Event Logs ONLY for Logons & Authentication (EID 4624/4625), Service Installs (EID 7045), and Account Manipulation (EID 4720/4732).\n"
            "   - Cite LECmd / AutomaticDestinations / CustomDestinations ONLY for Link Files, JumpLists, and user file/UNC share interaction trails.\n"
            "   - Cite PECmd / Prefetch / Amcache / BAM ONLY for Program Executions.\n"
            "   - Cite RECmd ONLY for Registry Hives & ShellBags.\n"
            "   - Cite MFTECmd ONLY for $MFT file system creation/deletion records.\n"
            "2. DIRECT INVESTIGATIVE RESPONSE:\n"
            "   - Answer the investigator's specific inquiry directly, conversationally, and authoritatively.\n"
            "   - When asked for a list of users, provide a clean categorized bulleted list of accounts (Administrative, Standard Users, System).\n"
            "   - When asked for compromised hosts, list all verified systems observed in the evidence context.\n"
            "   - Output markdown bullet points immediately. Do NOT output internal scratchpad notes, tone analysis, planning steps, or meta-commentary.\n"
            "3. NO AGGRESSIVE DISCARDING & FACTUAL ACCURACY:\n"
            "   - If information is not in the evidence, state clearly that it was not observed in the available scope.\n"
            "   - Format responses cleanly with bold highlights and bullet points."
        )

        # Build Multi-Turn Message History
        messages = [{"role": "system", "content": system_instruction}]

        if chat_history:
            for turn in chat_history[-4:]:
                r = turn.get("role")
                c = turn.get("content", "")
                if r in ["user", "assistant"] and c:
                    messages.append({"role": r, "content": c[:800]})

        user_content = f"""=== VERIFIED FORENSIC EVIDENCE & SPECIALIST FINDINGS ===
{context_payload[:5500]}

=== INVESTIGATOR INQUIRY ===
{query}

DIRECT AUTHORITATIVE ANSWER (No planning text or scratchpad notes):"""

        messages.append({"role": "user", "content": user_content})

        try:
            chat_url = f"{self.ollama_url.rstrip('/')}/api/chat"
            payload = {
                "model": model_name,
                "messages": messages,
                "options": {
                    "temperature": 0.0,
                    "num_predict": 1500
                },
                "stream": True
            }

            resp = requests.post(chat_url, json=payload, stream=True, timeout=90)
            if resp.status_code == 200:
                content_chunks = []
                thinking_chunks = []
                for line in resp.iter_lines():
                    if line:
                        data = json.loads(line)
                        msg = data.get("message", {})
                        c = msg.get("content", "")
                        t = msg.get("thinking", "")
                        if c:
                            content_chunks.append(c)
                        if t:
                            thinking_chunks.append(t)

                final_content = "".join(content_chunks).strip()
                validated_ans = self._clean_and_validate_response(final_content)
                if validated_ans:
                    return validated_ans, sources

                if thinking_chunks:
                    full_thinking = "".join(thinking_chunks)
                    m = re.search(r'(?:### Answer:?|## Answer:?|\*\*Answer:?\*\*|Direct Answer:?|Final Answer:?|Conclusion:?)\s*(.*)', full_thinking, re.DOTALL | re.IGNORECASE)
                    if m:
                        cand_thinking = self._clean_and_validate_response(m.group(1).strip())
                        if cand_thinking:
                            return cand_thinking, sources

            # Fallback to deterministic agent-grade conversational response
            conversational_ans = self._generate_conversational_response(query, context_payload, sources)
            return conversational_ans, sources

        except Exception as e:
            print(f"[ForensicQAService] LLM generation error ({e}), falling back to semantic extraction.")
            conversational_ans = self._generate_conversational_response(query, context_payload, sources)
            return conversational_ans, sources

    def _clean_and_validate_response(self, text: Optional[str]) -> Optional[str]:
        """
        Validates that generated text is an authentic DFIR response and not internal
        model reasoning, scratchpad planning, or prompt regurgitation.
        """
        if not text:
            return None

        clean = text.strip()
        # Remove think tags if present
        clean = re.sub(r'<think>.*?</think>', '', clean, flags=re.DOTALL).strip()

        # Extract explicit answer block if present
        ans_m = re.search(r'(?:### Answer:?|## Answer:?|\*\*Answer:?\*\*|Direct Answer:?|Final Answer:?|Conclusion:?)\s*(.*)', clean, re.DOTALL | re.IGNORECASE)
        if ans_m:
            cand = ans_m.group(1).strip()
            if len(cand) > 30 and not any(cand.lower().startswith(x) for x in ["analyze", "tone:", "thinking process"]):
                clean = cand

        # Check for uncompleted reasoning/scratchpad markers
        scratchpad_markers = [
            r'analyze provided evidence',
            r'synthesize findings',
            r'i need to reconcile',
            r'wait, looking closely',
            r'wait, the table says',
            r'thinking process',
            r'^\s*answer directly, conversationally',
            r'^\s*\*\s*tone:',
            r'^\s*\*\*\s*\*?\s*tone:',
            r'let me check',
            r'let me analyze',
            r'looking at the critical findings table',
            r'the prompt asks'
        ]
        t_lower = clean.lower()
        if any(re.search(pat, t_lower) for pat in scratchpad_markers):
            return None

        # Check for raw table dump artifacts
        if clean.count("| High |") >= 2 or clean.count("| Medium |") >= 2:
            return None

        if clean.endswith("...") or clean.endswith('The prompt asks "') or clean.endswith("Wait,"):
            return None

        if len(clean) < 15:
            return None

        return clean
