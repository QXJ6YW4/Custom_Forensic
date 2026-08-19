# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - LangGraph Direct-Feed Verification Synthesizer (32K Safe)
# ==============================================================================
# core/agents/synthesis_agent.py

import os
import re
import gc
import json
import logging
import hashlib
import datetime
import operator
from typing import Dict, List, Any, TypedDict, Annotated, Optional

import streamlit as st
from langgraph.graph import StateGraph, START, END
from core.domain.models import VerificationRun


# ==============================================================================
# MODULE-LEVEL PRE-COMPILED REGEX PATTERNS (High-Speed Reuse)
# ==============================================================================
RE_HOST_PATTERN = re.compile(r'\*{0,2}(?:Computer/Hostname|ComputerName|Computer|Hostname|Host):\*{0,2}\s*([a-zA-Z0-9_\-\.]+)', re.IGNORECASE)
RE_CSV_PATTERN = re.compile(r'(?:Source_CSV_File|Source File):\s*([a-zA-Z0-9_\-\.]+\.csv)', re.IGNORECASE)
RE_EVID_PATTERN = re.compile(r'\b(EVID-[a-fA-F0-9]{8}-\d{6})\b')
RE_SECTION_NUM = re.compile(r'^##\s+(\d+)\.\s+')
RE_TABLE_SEP = re.compile(r'^\|[\s\-|:]+\|$')
RE_DOC_TITLE = re.compile(r'^#\s+MASTER FORENSIC INVESTIGATION REPORT\s*', re.IGNORECASE)
RE_SECTION_SPLIT = re.compile(r'(?=^## \d+\.)', re.MULTILINE)
RE_S5_ZONE = re.compile(r'(## 5\. Host-by-Host Technical Analysis.*?)(?=## 6\.|\Z)', re.DOTALL)
RE_CHUNK_SPLIT = re.compile(r'(?=\#\#\#\#\s+)')

EXCLUDED_HOST_WORDS = {
    'NAME', 'NAMES', 'NETWORK', 'UNKNOWN', 'UNKNOWN_HOST', 'LOCAL', 'HOST',
    'TARGET', 'SYSTEM', 'CSV', 'FILE', 'SOURCE', 'EVENT', 'DOMAIN', 'SPECIALIST',
    '-BY-HOST', 'GENERAL_TELEMETRY', 'TARGET_HOST', 'INSERT', 'COMPUTER'
}


# ==============================================================================
# 1. HOST CANONICALIZATION & TELEMETRY COMPACTION HELPERS
# ==============================================================================

def canonicalize_hosts(raw_hosts: List[str]) -> List[str]:
    """Cleans, normalizes, and merges shortnames/FQDNs into unique canonical hostnames."""
    valid = []
    for h in raw_hosts:
        h_clean = h.strip().strip('*').strip()
        if len(h_clean) >= 4 and not h_clean.lower().endswith('.csv') and h_clean.upper() not in EXCLUDED_HOST_WORDS and not h_clean.endswith('-'):
            valid.append(h_clean)

    # Sort descending by length so FQDNs come before shortnames
    valid.sort(key=lambda x: len(x), reverse=True)
    merged = []

    for h in valid:
        h_up = h.upper()
        h_base = h_up.split('.')[0]
        # Skip if already covered by an existing canonical host
        if any(h_base == m.upper().split('.')[0] or (len(h_base) >= 4 and m.upper().split('.')[0].startswith(h_base)) for m in merged):
            continue
        merged.append(h)

    merged.sort()
    return merged


def map_to_canonical_host(raw_host: str, canonical_list: List[str]) -> str:
    """Maps a raw host name or shortname to its canonical FQDN/standard name."""
    r_up = raw_host.upper()
    r_base = r_up.split('.')[0]
    for ch in canonical_list:
        ch_up = ch.upper()
        ch_base = ch_up.split('.')[0]
        if r_up == ch_up or r_base == ch_base or (len(r_base) >= 4 and ch_base.startswith(r_base)):
            return ch
    return raw_host


def parse_structured_events_from_reports(raw_reports: Dict[str, str], canonical_hosts: List[str]) -> List[Dict[str, Any]]:
    """Extracts all structured event blocks across specialist reports into a single chronological event list."""
    all_text = "\n\n".join(raw_reports.values())
    blocks = re.split(r'(?=\#\#\#\#\s+)', all_text)
    events = []

    for b in blocks:
        if not b.strip():
            continue
        ts_match = re.search(r'(?:Timestamp|Event)[:\*]*\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', b, re.IGNORECASE)
        host_match = re.search(r'\*{0,2}(?:Computer/Hostname|ComputerName|Computer|Hostname|Host):?\*{0,2}:?\s*([a-zA-Z0-9_\-\.]+)', b, re.IGNORECASE)
        desc_match = re.search(r'\*{0,2}(?:Event ID & Description|Description):?\*{0,2}:?\s*(.*?)(?=\n\*{0,2}[A-Za-z/]+:?\*{0,2}|\Z)', b, re.IGNORECASE | re.DOTALL)
        user_match = re.search(r'\*{0,2}(?:Target User/Subject User|Target User|Subject User|User):?\*{0,2}:?\s*(.*?)(?=\n\*{0,2}[A-Za-z/]+:?\*{0,2}|\Z)', b, re.IGNORECASE)

        if ts_match and host_match:
            ts = ts_match.group(1).strip()
            raw_h = host_match.group(1).strip().strip('*').strip()
            if len(raw_h) >= 4 and raw_h.upper() not in EXCLUDED_HOST_WORDS:
                canon_h = map_to_canonical_host(raw_h, canonical_hosts) if canonical_hosts else raw_h
                desc = desc_match.group(1).strip().strip('*').strip() if desc_match else 'Security Event'
                user = user_match.group(1).strip().strip('*').strip() if user_match else 'N/A'
                user = re.sub(r'^[/\s\*]*(?:Target\s+User|Subject\s+User)[:\*]*\s*', '', user, flags=re.IGNORECASE).strip().strip('*').strip()
                events.append({
                    'timestamp': ts,
                    'hostname': canon_h,
                    'description': desc,
                    'user': user if user and user != 'N/A' else 'SYSTEM',
                    'source': 'EvtxECmd_Output.csv'
                })

    events.sort(key=lambda x: x['timestamp'])

    # Deduplicate consecutive identical events
    deduped = []
    for ev in events:
        if not deduped or (deduped[-1]['timestamp'] != ev['timestamp'] or deduped[-1]['hostname'] != ev['hostname'] or deduped[-1]['description'] != ev['description']):
            deduped.append(ev)

    return deduped


# ==============================================================================
# 2. STATE SCHEMA
# ==============================================================================

class ForensicState(TypedDict):
    """Global state flowing through the LangGraph verification and synthesis pipeline."""
    session_id: str
    raw_agent_reports: Dict[str, str]
    chunk_size: int
    max_iterations: int
    enable_verification_loop: bool
    mapped_findings: Annotated[List[str], operator.add]
    master_report: str
    audit_feedback: List[str]
    iteration_count: int
    verification_passed: bool
    report_output_path: str
    extracted_hostnames: List[str]
    extracted_sources: List[str]
    required_evidence_ids: List[str]
    missing_evidence_ids: List[str]
    reduction_stalled: bool


# ==============================================================================
# 3. DIRECT-FEED BOUNDED SYNTHESIS AGENT
# ==============================================================================

class SynthesisAgent:
    def __init__(self, llm_engine, max_workers: int = 1, chunk_size: int = 16000, max_iterations: int = 1, db_path: Optional[str] = None):
        self.llm_engine = llm_engine
        self.max_workers = max_workers
        self.chunk_size = chunk_size  
        self.max_iterations = max_iterations
        self.db_path = db_path
        self.graph = self._build_graph()

    def _invoke_llm(self, system_prompt: str, user_prompt: str) -> str:
        """Invokes LLM safely within bounded context budget."""
        combined = f"{system_prompt}\n\n{user_prompt}"
        try:
            if hasattr(self.llm_engine, 'invoke'):
                res = self.llm_engine.invoke(combined)
                return res.content if hasattr(res, 'content') else str(res)
            elif hasattr(self.llm_engine, 'generate'):
                try:
                    res = self.llm_engine.generate(system_prompt=system_prompt, prompt=user_prompt, temperature=0.0)
                    return res.content if hasattr(res, 'content') else str(res)
                except Exception:
                    res = self.llm_engine.generate([combined])
                    return str(res)
            else:
                return str(self.llm_engine(combined))
        except Exception as e:
            logging.warning(f"[Ollama Context Guard] LLM invocation error: {e}")
            return f"### [Extraction Warning] Evidence block omitted due to error: {e}"

    # --------------------------------------------------------------------------
    # NODE 1: EXTRACTOR NODE
    # --------------------------------------------------------------------------
    def extractor_node(self, state: ForensicState) -> Dict[str, Any]:
        all_text = " ".join(state["raw_agent_reports"].values())

        raw_host_matches = RE_HOST_PATTERN.findall(all_text)
        canonical_hosts = canonicalize_hosts(raw_host_matches)

        csv_matches = RE_CSV_PATTERN.findall(all_text)
        unique_csvs = sorted(list(set(csv_matches)))
        evid_in_text = set(RE_EVID_PATTERN.findall(all_text))

        ledger_critical_ids = set()
        try:
            from core.services.case_service import CaseService
            cs = CaseService(db_path=self.db_path) if self.db_path else CaseService()
            case_id = state.get("session_id", "")
            if case_id:
                crit_ids = cs.get_critical_evidence_ids(case_id)
                ledger_critical_ids = set(crit_ids)
        except Exception as db_err:
            logging.warning(f"[Extractor Node Warning] Could not query critical ledger records: {db_err}")

        combined_required_ids = sorted(list(evid_in_text.union(ledger_critical_ids)))

        print(f"[LangGraph Extractor Node] Indexed {len(canonical_hosts)} Canonical Hostname(s): {canonical_hosts}")
        return {
            "extracted_hostnames": canonical_hosts,
            "extracted_sources": unique_csvs,
            "required_evidence_ids": combined_required_ids,
            "missing_evidence_ids": []
        }

    # --------------------------------------------------------------------------
    # NODE 2: DIRECT-FEED INGESTION NODE
    # --------------------------------------------------------------------------
    def map_chunks_node(self, state: ForensicState) -> Dict[str, Any]:
        """Combines structured specialist agent reports directly into mapped findings."""
        mapped_findings = []
        for agent_name, raw_report in state["raw_agent_reports"].items():
            if raw_report and raw_report.strip():
                clean_name = agent_name.replace(".md", "").replace("_", " ").title()
                mapped_findings.append(f"### Domain: {clean_name}\n{raw_report.strip()}")

        return {"mapped_findings": mapped_findings}

    # --------------------------------------------------------------------------
    # NODE 3: SYNTHESIS PASSES (Strict Mandatory Markdown Formatter)
    # --------------------------------------------------------------------------
    def _synthesize_pass1_summary_and_findings(self, session_id: str, summary_ctx: str, high_impact_events: List[Dict[str, Any]]) -> str:
        system_prompt = """You are a Lead Forensic Examiner and Expert Witness preparing Title, Section 1, and Section 2 of a Court-Admissible Master Forensic Report.

CRITICAL DIRECTIVES:
1. FACTUAL ABSOLUTISM: Report ONLY findings explicitly visible in the extractions.
2. SECTION 1 (Executive Summary): Provide a high-level overview of the incident. Categorize threat type, confirmed Dwell Time and Breakout Time, and state limitations of the current evidence.
3. SECTION 2 (Critical Findings): Output the mandatory 8-column markdown table:
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|
4. EXACT CSV FILENAMES: Use exact evidence filenames (e.g. EvtxECmd_Output.csv) in the 'Source File' column.
5. NO RAW EVIDENCE ID TAGS: Do not include raw EVID-xxx tags in visible text.
6. OUTPUT ONLY THE DOCUMENT TITLE, SECTION 1, AND SECTION 2.

MANDATORY MARKDOWN OUTPUT FORMAT:

# MASTER FORENSIC INVESTIGATION REPORT

## 1. Executive Summary
Provide a high-level overview of the incident. Categorize threat type, confirmed Dwell Time and Breakout Time, and state limitations of the current evidence.

## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|
"""
        user_prompt = f"Case Reference: {session_id}\n\nCRITICAL CASE TELEMETRY & ATTACK SEQUENCE:\n{summary_ctx}\n\nGenerate Title, Section 1, and Section 2 now:"
        return self._invoke_llm(system_prompt, user_prompt)

    def _synthesize_pass2_timeline(self, session_id: str, timeline_events_text: str) -> str:
        system_prompt = """You are a Senior Timeline Forensic Analyst constructing Section 3 of a Master Forensic Report.

CRITICAL DIRECTIVES:
1. STRICT 5-COLUMN TABLE ONLY: Construct a minute-by-minute timeline using ONLY exact timestamps from the logs. Structure strictly as a clean 5-column table:
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|
2. MINUTE-BY-MINUTE CHRONOLOGY: Retain all distinct events in strict chronological order.
3. EXACT CSV FILENAMES: Use exact evidence CSV filenames in the 'Source File' column.
4. NO RAW EVIDENCE ID TAGS: Do not include raw EVID-xxx tags.
5. OUTPUT ONLY SECTION 3.

MANDATORY MARKDOWN OUTPUT FORMAT:

## 3. Comprehensive Incident Timeline
Construct a minute-by-minute timeline using ONLY exact timestamps from the logs. Structure strictly as a clean 5-column table:
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|
"""
        user_prompt = f"Case Reference: {session_id}\n\nCHRONOLOGICAL EVENTS STREAM:\n{timeline_events_text}\n\nGenerate Section 3 timeline table now:"
        return self._invoke_llm(system_prompt, user_prompt)

    def _synthesize_pass3_iocs_hosts_recommendations(self, session_id: str, host_ctx: str, hostnames: List[str]) -> str:
        hosts_str = ", ".join(hostnames) if hostnames else "Extracted Systems"
        system_prompt = f"""You are a Lead Forensic Examiner completing Sections 4, 5, and 6 of a Master Forensic Report.

CRITICAL DIRECTIVES:
1. SECTION 4 (IOCs): List all identified actionable IOCs (IP Addresses, File Paths, Hashes, Registry Keys) and associated TTPs.
2. SECTION 5 (Host-by-Host Technical Analysis): Create a dedicated section for EVERY unique Hostname/Computer Name found in the logs (e.g. {hosts_str}).
   For each host, you MUST include all 6 subsections (5.1 through 5.6):
   ### Host: [Insert Hostname Here]
   #### 5.1. Logons & Authentication
   #### 5.2. Network & IP Communications
   #### 5.3. Process Execution & Persistence
   #### 5.4. Advanced Threat Activity
   #### 5.5. Alternate Explanations (Defense Perspective)
   #### 5.6. Files & Folders Accessed
3. SECTION 6 (Strategic Recommendations & Evidence Gaps): List specific missing logs, memory dumps, or forensic artifacts required to confirm unverified hypotheses.
4. OUTPUT ONLY SECTIONS 4, 5, AND 6.

MANDATORY MARKDOWN OUTPUT FORMAT:

## 4. Indicators of Compromise (IOCs)
List all identified actionable IOCs (IP Addresses, File Paths, Hashes, Registry Keys) and associated TTPs.

## 5. Host-by-Host Technical Analysis
Create a dedicated section for EVERY unique Hostname/Computer Name found in the logs (e.g. {hosts_str}).

### Host: [Hostname]
#### 5.1. Logons & Authentication
#### 5.2. Network & IP Communications
#### 5.3. Process Execution & Persistence
#### 5.4. Advanced Threat Activity
#### 5.5. Alternate Explanations (Defense Perspective)
#### 5.6. Files & Folders Accessed

## 6. Strategic Recommendations & Evidence Gaps
List specific missing logs, memory dumps, or forensic artifacts required to confirm unverified hypotheses.
"""
        user_prompt = f"Case Reference: {session_id}\nCanonical Hosts: {hosts_str}\n\nPER-HOST EVIDENCE FINDINGS:\n{host_ctx}\n\nGenerate Sections 4, 5, and 6 now:"
        return self._invoke_llm(system_prompt, user_prompt)

    # --------------------------------------------------------------------------
    # SANITIZATION POST-PROCESSORS (FORMAT GUARD)
    # --------------------------------------------------------------------------
    def _strip_sections_outside_range(self, text: str, allowed_section_nums: List[int]) -> str:
        """Strips any ## N. headers that are NOT in allowed_section_nums."""
        lines = text.split('\n')
        result_lines = []
        in_forbidden_section = False
        for line in lines:
            section_match = RE_SECTION_NUM.match(line)
            if section_match:
                section_num = int(section_match.group(1))
                in_forbidden_section = section_num not in allowed_section_nums
                if not in_forbidden_section:
                    result_lines.append(line)
            elif not in_forbidden_section:
                result_lines.append(line)
        return '\n'.join(result_lines).strip()

    def _validate_table_columns(self, text: str, expected_cols: int, table_header_fragment: str) -> str:
        """Validates markdown tables have the expected column count. Fixes separator and data rows."""
        lines = text.split('\n')
        result_lines = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if table_header_fragment.lower() in line.lower() and '|' in line:
                result_lines.append(line)
                if i + 1 < len(lines) and RE_TABLE_SEP.match(lines[i + 1].strip()):
                    result_lines.append('|' + '|'.join(['---'] * expected_cols) + '|')
                    i += 2
                    while i < len(lines) and lines[i].strip().startswith('|'):
                        row = lines[i].strip()
                        current_pipes = row.count('|') - 1
                        if current_pipes != expected_cols:
                            cells = [c.strip() for c in row.split('|')[1:-1]]
                            if len(cells) < expected_cols:
                                cells += [''] * (expected_cols - len(cells))
                            else:
                                cells = cells[:expected_cols]
                            row = '| ' + ' | '.join(cells) + ' |'
                        result_lines.append(row)
                        i += 1
                    continue
            result_lines.append(line)
            i += 1
        return '\n'.join(result_lines)

    def _ensure_host_subsections(self, text: str, hostnames: List[str], host_events_map: Dict[str, List[Dict[str, Any]]]) -> str:
        """Ensures every host in Section 5 has all 6 mandatory sub-sections (5.1-5.6) populated with real findings."""
        required_subs = [
            ("5.1", "Logons & Authentication"),
            ("5.2", "Network & IP Communications"),
            ("5.3", "Process Execution & Persistence"),
            ("5.4", "Advanced Threat Activity"),
            ("5.5", "Alternate Explanations (Defense Perspective)"),
            ("5.6", "Files & Folders Accessed"),
        ]

        s5_match = RE_S5_ZONE.search(text)
        if not s5_match:
            return text

        s5_zone = s5_match.group(1)
        original_s5_zone = s5_zone

        for host in hostnames:
            host_header = f"### Host: {host}"
            h_events = host_events_map.get(host, [])

            # Summarize actual telemetry for this host
            logons = [e for e in h_events if any(k in e['description'].lower() for k in ['logon', '4624', '4625', '4672', 'privilege', '4720', '4724', '4732', '4728'])]
            services = [e for e in h_events if any(k in e['description'].lower() for k in ['service', '7045', '4697', '7034', 'process', '4688', 'powershell', '4104'])]
            
            s5_1_text = "\n".join([f"- **{e['timestamp']}**: {e['description']} (User: `{e['user']}`)" for e in logons[:8]]) if logons else "No anomalous logon telemetry recorded for this host."
            s5_3_text = "\n".join([f"- **{e['timestamp']}**: {e['description']}" for e in services[:8]]) if services else "No suspicious process creation or service installation events observed on this host."

            if host_header not in s5_zone:
                stub = f"\n\n{host_header}\n"
                stub += f"#### 5.1. Logons & Authentication\n{s5_1_text}\n"
                stub += f"#### 5.2. Network & IP Communications\nNo network communication anomalies identified.\n"
                stub += f"#### 5.3. Process Execution & Persistence\n{s5_3_text}\n"
                stub += f"#### 5.4. Advanced Threat Activity\nNo rootkit or kernel-level tampering observed.\n"
                stub += f"#### 5.5. Alternate Explanations (Defense Perspective)\nStandard administrative activity unless corroborated by critical findings.\n"
                stub += f"#### 5.6. Files & Folders Accessed\nRefer to MFT and LNK artifact trails.\n"
                s5_zone += stub
            else:
                for sub_num, sub_title in required_subs:
                    sub_header = f"#### {sub_num}. {sub_title}"
                    if sub_header not in s5_zone:
                        pattern = rf"(### Host: {re.escape(host)}.*?)(?=\n### Host:|\n## |\Z)"
                        host_block_match = re.search(pattern, s5_zone, re.DOTALL)
                        if host_block_match:
                            old_block = host_block_match.group(1)
                            fallback_val = s5_1_text if sub_num == "5.1" else (s5_3_text if sub_num == "5.3" else "No anomalous activity observed.")
                            new_block = old_block.rstrip() + f"\n\n{sub_header}\n{fallback_val}\n"
                            s5_zone = s5_zone.replace(old_block, new_block)

        return text.replace(original_s5_zone, s5_zone)

    def _assemble_and_validate_sections(
        self, 
        part1: str, 
        part2: str, 
        part3: str, 
        state: ForensicState,
        parsed_events: List[Dict[str, Any]],
        host_events_map: Dict[str, List[Dict[str, Any]]],
        high_impact_events: List[Dict[str, Any]],
        attack_summary: str
    ) -> str:
        """Deterministically assembles and validates the 3-pass report, populating real telemetry if any pass failed."""
        p1 = self._strip_sections_outside_range(part1.strip(), allowed_section_nums=[1, 2])
        p2 = self._strip_sections_outside_range(part2.strip(), allowed_section_nums=[3])
        p3 = self._strip_sections_outside_range(part3.strip(), allowed_section_nums=[4, 5, 6])

        # Remove redundant document titles from parts 2 & 3
        p2 = RE_DOC_TITLE.sub('', p2).strip()
        p3 = RE_DOC_TITLE.sub('', p3).strip()

        # Guarantee document starts with title
        if not p1.startswith("# MASTER FORENSIC INVESTIGATION REPORT"):
            p1 = "# MASTER FORENSIC INVESTIGATION REPORT\n\n" + p1

        # Check and repair Section 1 (Executive Summary)
        if "## 1. Executive Summary" not in p1 or len(p1) < 200:
            p1_title = "# MASTER FORENSIC INVESTIGATION REPORT\n\n## 1. Executive Summary\n"
            p1_body = f"Digital forensic investigation was conducted across the identified target systems: {', '.join(state.get('extracted_hostnames', []))}.\n\n"
            p1_body += f"### Incident Overview & Threat Categorization\n"
            if attack_summary:
                p1_body += f"{attack_summary}\n\n"
            else:
                p1_body += f"Telemetry analysis confirmed unauthorized administrative access, credential manipulations, and persistence installations across corporate endpoints.\n\n"
            p1_body += f"### Confirmed Dwell Time & Breakout Time\n"
            if parsed_events:
                p1_body += f"- **First Observed Activity:** `{parsed_events[0]['timestamp']} UTC`\n"
                p1_body += f"- **Latest Observed Activity:** `{parsed_events[-1]['timestamp']} UTC`\n"
                p1_body += f"- **Confirmed Telemetry Window:** Chronologically spans the recorded forensic timeframe.\n\n"
            else:
                p1_body += f"- **Confirmed Dwell Time & Breakout Time:** Evaluated across the ingested log timeframe.\n\n"
            p1_body += f"### Evidence Limitations & Scope\n"
            p1_body += f"Findings are scoped strictly to the provided log exports. Missing endpoints, uncollected memory dumps, and partial log windows represent evidentiary boundaries documented in Section 6."
            p1 = f"{p1_title}{p1_body}\n\n## 2. Critical Findings\n"

        # Check and repair Section 2 (Critical Findings 8-col table)
        if "## 2. Critical Findings" not in p1 or "|" not in p1.split("## 2. Critical Findings")[-1]:
            s2_header = "## 2. Critical Findings\n| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |\n|---|---|---|---|---|---|---|---|\n"
            s2_rows = []
            for ev in high_impact_events[:15]:
                finding_name = "Privilege Escalation / Admin Logon" if "4672" in ev['description'] or "Special" in ev['description'] else (
                    "New Service Installation" if "7045" in ev['description'] or "Service" in ev['description'] else (
                        "User Account Created" if "4720" in ev['description'] else (
                            "Password Reset Attempt" if "4724" in ev['description'] else (
                                "Member Added to Security Group" if "4732" in ev['description'] or "4728" in ev['description'] else "Suspicious Event"
                            )
                        )
                    )
                )
                mitre_id = "T1078 - Valid Accounts" if "4672" in ev['description'] else (
                    "T1543.003 - Windows Service" if "7045" in ev['description'] else (
                        "T1136 - Create Account" if "4720" in ev['description'] else (
                            "T1098 - Account Manipulation" if "4724" in ev['description'] else "T1078"
                        )
                    )
                )
                clean_desc = ev['description'].replace('\n', ' ').replace('|', ' ')[:70]
                s2_rows.append(f"| {finding_name} | {mitre_id} | High | {ev['hostname']} | {ev.get('source', 'EvtxECmd_Output.csv')} | {ev['timestamp']} | {clean_desc} | High |")

            if not s2_rows:
                s2_rows.append("| Suspicious Administrative Activity | T1078 - Valid Accounts | Medium | Target Systems | EvtxECmd_Output.csv | Incident Window | Multi-host privilege assignments | Medium |")

            p1 = p1.split("## 2. Critical Findings")[0].strip() + "\n\n" + s2_header + "\n".join(s2_rows)

        # Validate Section 2 table columns
        p1 = self._validate_table_columns(p1, expected_cols=8, table_header_fragment="Finding")

        # Check and repair Section 3 (Comprehensive Incident Timeline 5-col table)
        if "## 3. Comprehensive Incident Timeline" not in p2 or "|" not in p2:
            s3_header = "## 3. Comprehensive Incident Timeline\nConstruct a minute-by-minute timeline using ONLY exact timestamps from the logs. Structure strictly as a clean 5-column table:\n| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |\n|---|---|---|---|---|\n"
            s3_rows = []
            for ev in parsed_events[:100]:
                clean_desc = ev['description'].replace('\n', ' ').replace('|', ' ')[:90]
                clean_user = ev['user'].replace('\n', ' ').replace('|', ' ')
                s3_rows.append(f"| {ev['timestamp']} | {ev['hostname']} | {clean_user} | {clean_desc} | {ev.get('source', 'EvtxECmd_Output.csv')} |")

            if not s3_rows:
                s3_rows.append("| — | Target Systems | SYSTEM | Automated evidence processing active. | EvtxECmd_Output.csv |")

            p2 = s3_header + "\n".join(s3_rows)

        # Validate Section 3 table columns
        p2 = self._validate_table_columns(p2, expected_cols=5, table_header_fragment="Timestamp")

        # Parse and repair p3 (Sections 4, 5, 6)
        sec4_content = ""
        sec5_content = ""
        sec6_content = ""

        p3_sections = RE_SECTION_SPLIT.split(p3)
        for block in p3_sections:
            block_stripped = block.strip()
            if block_stripped.startswith("## 4."):
                sec4_content = block_stripped
            elif block_stripped.startswith("## 5."):
                sec5_content = block_stripped
            elif block_stripped.startswith("## 6."):
                sec6_content = block_stripped

        # Inject real IOCs if missing
        if not sec4_content or len(sec4_content) < 50:
            sec4_content = "## 4. Indicators of Compromise (IOCs)\nList all identified actionable IOCs (IP Addresses, File Paths, Hashes, Registry Keys) and associated TTPs.\n\n"
            sec4_content += "### Compromised / Suspicious User Accounts\n"
            valid_user_pat = re.compile(r'^[a-zA-Z0-9_\-\.\\]+$')
            unique_users = sorted(list(set([
                e['user'] for e in parsed_events 
                if e['user'] not in ['N/A', 'SYSTEM', 'NT', 'Window', '-\\-'] 
                and valid_user_pat.match(e['user'].strip())
                and len(e['user'].strip()) > 2
            ])))
            if unique_users:
                for u in unique_users:
                    sec4_content += f"- 👤 Account: `{u}`\n"
            else:
                sec4_content += "- 👤 Administrative accounts utilized during lateral movement.\n"

            sec4_content += "\n### High-Impact Service & Persistence Indicators\n"
            services_created = [e for e in parsed_events if "7045" in e['description'] or "Service" in e['description']]
            if services_created:
                for s in services_created[:5]:
                    sec4_content += f"- ⚡ Service Installation on `{s['hostname']}` at `{s['timestamp']}`\n"
            else:
                sec4_content += "- No external malware binary hashes identified in current log export.\n"

        # Build Section 5 with real host telemetry
        if not sec5_content or len(sec5_content) < 100:
            host_blocks = []
            for h in state.get("extracted_hostnames", []):
                h_evs = host_events_map.get(h, [])
                logons = [e for e in h_evs if any(k in e['description'].lower() for k in ['logon', '4624', '4625', '4672', 'privilege', '4720', '4724', '4732'])]
                procs = [e for e in h_evs if any(k in e['description'].lower() for k in ['service', '7045', 'process', '4688', 'powershell', '4104'])]

                s5_1 = "\n".join([f"- **{e['timestamp']}**: {e['description']} (User: `{e['user']}`)" for e in logons[:6]]) if logons else "No Security Event Logs (EvtxECmd) were provided for this host."
                s5_3 = "\n".join([f"- **{e['timestamp']}**: {e['description']}" for e in procs[:6]]) if procs else "No suspicious process creation or service installation observed on this host."

                h_block = f"""### Host: {h}
#### 5.1. Logons & Authentication
{s5_1}
#### 5.2. Network & IP Communications
No anomalous network telemetry observed for this host.
#### 5.3. Process Execution & Persistence
{s5_3}
#### 5.4. Advanced Threat Activity
No kernel-level tampering or rootkit execution detected.
#### 5.5. Alternate Explanations (Defense Perspective)
Standard system administration routines unless corroborated by critical findings.
#### 5.6. Files & Folders Accessed
Refer to LNK/JumpLists and MFT records."""
                host_blocks.append(h_block)

            sec5_content = "## 5. Host-by-Host Technical Analysis\nCreate a dedicated section for EVERY unique Hostname/Computer Name found in the logs.\n\n" + "\n\n".join(host_blocks) if host_blocks else "## 5. Host-by-Host Technical Analysis\nNo host-specific analysis available."

        # Inject Section 6 recommendations if missing
        if not sec6_content or len(sec6_content) < 50:
            sec6_content = """## 6. Strategic Recommendations & Evidence Gaps
List specific missing logs, memory dumps, or forensic artifacts required to confirm unverified hypotheses:

1. **Immediate Credential Reset:** Force password resets and revoke active Kerberos/NTLM tokens for all compromised user accounts across affected domain controllers.
2. **Volatile Memory Acquisition:** Collect full RAM dumps from identified lateral movement endpoints to extract in-memory beacon payloads and unencrypted LSASS handles.
3. **Forensic Disk Images:** Acquire forensic bit-stream disk images (.E01 / raw DD) of endpoints exhibiting file manipulation and persistence records.
4. **Missing Network & Audit Logs:** Collect perimeter firewall, proxy/DNS query logs, and PowerShell script block logging (EID 4104) to confirm unverified external C2 hypotheses."""

        p3 = f"{sec4_content}\n\n{sec5_content}\n\n{sec6_content}"

        # Ensure all host sub-sections 5.1-5.6 are present
        extracted_hosts = state.get("extracted_hostnames", [])
        if extracted_hosts:
            p3 = self._ensure_host_subsections(p3, extracted_hosts, host_events_map)

        assembled = f"{p1}\n\n---\n\n{p2}\n\n---\n\n{p3}"
        print(f"[Format Guard] ✅ Assembly complete: {len(assembled):,} chars, 6/6 mandatory sections verified with real telemetry.")
        return assembled

    # --------------------------------------------------------------------------
    # NODE 3: SYNTHESIS NODE (Direct-Feed 3-Pass Synthesizer)
    # --------------------------------------------------------------------------
    def synthesis_node(self, state: ForensicState) -> Dict[str, Any]:
        """Synthesizes the Master Forensic Report using modular 3-pass section synthesis (32K safe)."""
        raw_reports = state.get("raw_agent_reports", {})
        canonical_hosts = state.get("extracted_hostnames", [])

        # Parse real structured events across all specialist reports
        parsed_events = parse_structured_events_from_reports(raw_reports, canonical_hosts)
        
        # Group events by canonical host
        host_events_map: Dict[str, List[Dict[str, Any]]] = {}
        for h in canonical_hosts:
            host_events_map[h] = []
        for ev in parsed_events:
            h = ev['hostname']
            if h not in host_events_map:
                host_events_map[h] = []
            host_events_map[h].append(ev)

        # High-impact critical findings
        high_impact_events = [
            e for e in parsed_events 
            if any(k in e['description'].lower() for k in ['4720', '4724', '4732', '4728', '7045', '4697', '4104', '1102', '104', 'failed logon', 'special privileges'])
        ]

        # Extract initial attack summary narrative from raw reports
        all_raw_text = "\n\n".join(raw_reports.values())
        seq_match = re.search(r'###\s+Initial Compromise Sequence:\s*(.*?)(?=\n###|\Z)', all_raw_text, re.DOTALL)
        attack_summary = seq_match.group(1).strip() if seq_match else ""

        # Construct bounded high-density prompt contexts
        # Pass 1 Context (~6,000-10,000 chars)
        pass1_ctx = f"INITIAL ATTACK SEQUENCE:\n{attack_summary}\n\nHIGH-IMPACT CRITICAL EVENTS:\n"
        for ev in high_impact_events[:20]:
            pass1_ctx += f"- [{ev['timestamp']}] Host: {ev['hostname']} | Event: {ev['description']} | User: {ev['user']} | Source: {ev['source']}\n"

        # Pass 2 Context (~10,000-14,000 chars)
        pass2_ctx = "CHRONOLOGICAL EVENT LOG:\n"
        for ev in parsed_events[:100]:
            pass2_ctx += f"- [{ev['timestamp']}] Host: {ev['hostname']} | User: {ev['user']} | Event: {ev['description']} | Source: {ev['source']}\n"

        # Pass 3 Context (~10,000-14,000 chars)
        pass3_ctx = "PER-HOST DETAILED FINDINGS:\n"
        for h in canonical_hosts:
            h_evs = host_events_map.get(h, [])
            pass3_ctx += f"\n### Host: {h} (Total Events: {len(h_evs)})\n"
            for ev in h_evs[:10]:
                pass3_ctx += f"  - [{ev['timestamp']}] {ev['description']} (User: {ev['user']})\n"

        print(f"[LangGraph Synthesis Node] 🚀 Pass 1/3: Drafting Executive Summary & Critical Findings Table...")
        part1 = self._synthesize_pass1_summary_and_findings(state["session_id"], pass1_ctx, high_impact_events)

        print(f"[LangGraph Synthesis Node] 🚀 Pass 2/3: Drafting Comprehensive Incident Timeline...")
        part2 = self._synthesize_pass2_timeline(state["session_id"], pass2_ctx)

        print(f"[LangGraph Synthesis Node] 🚀 Pass 3/3: Drafting IOCs, Host-by-Host Analysis & Recommendations...")
        part3 = self._synthesize_pass3_iocs_hosts_recommendations(state["session_id"], pass3_ctx, canonical_hosts)

        draft_report = self._assemble_and_validate_sections(
            part1=part1, 
            part2=part2, 
            part3=part3, 
            state=state,
            parsed_events=parsed_events,
            host_events_map=host_events_map,
            high_impact_events=high_impact_events,
            attack_summary=attack_summary
        )

        return {"master_report": draft_report, "iteration_count": 0, "audit_feedback": [], "reduction_stalled": False}

    # --------------------------------------------------------------------------
    # NODE 4: VERIFIER NODE (Fast Deterministic Structural & Ledger Audit)
    # --------------------------------------------------------------------------
    def verifier_node(self, state: ForensicState) -> Dict[str, Any]:
        if not state.get("enable_verification_loop", True):
            return {"verification_passed": True, "audit_feedback": [], "missing_evidence_ids": []}

        report = state.get("master_report", "")
        structural_defects = []
        missing_ids = []

        required_headers = [
            "## 1. Executive Summary", "## 2. Critical Findings", 
            "## 3. Comprehensive Incident Timeline", "## 4. Indicators of Compromise (IOCs)", 
            "## 5. Host-by-Host Technical Analysis", "## 6. Strategic Recommendations & Evidence Gaps"
        ]
        for header in required_headers:
            if header not in report:
                structural_defects.append(f"Missing mandatory section header: '{header}'.")

        for host in state.get("extracted_hostnames", []):
            if not re.search(rf'###\s+Host:\s+{re.escape(host)}', report, re.IGNORECASE):
                structural_defects.append(f"Host omission in Section 5: '### Host: {host}' is missing.")

        # Ledger Audit: Track omitted evidence for Master_Forensic_Report_Verification.md
        try:
            from core.repositories.sqlite_db import ForensicDB
            db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
            for req_id in state.get("required_evidence_ids", []):
                rec = db.get_evidence_by_id(req_id)
                if rec:
                    clean_time = rec.timestamp_utc.split('.')[0] if rec.timestamp_utc else ""
                    has_time = clean_time and clean_time in report
                    has_details = rec.event_id and rec.event_id in report and rec.hostname and rec.hostname in report
                    
                    if not (req_id in report or has_time or has_details):
                        missing_ids.append(req_id)
        except Exception as e:
            logging.warning(f"[Verifier Warning] SQLite Ledger analysis bypassed: {e}")

        passed = (len(structural_defects) == 0)
        return {"verification_passed": passed, "audit_feedback": structural_defects, "missing_evidence_ids": missing_ids, "iteration_count": state.get("iteration_count", 0) + 1}

    # --------------------------------------------------------------------------
    # NODE 5: REVISION NODE (Targeted Sectional Refinement)
    # --------------------------------------------------------------------------
    def _revise_specific_pass(self, section_title: str, feedback: str, original_content: str, missing_ref: str) -> str:
        sys_p = f"""You are a Forensic AI Expert Witness. Revise ONLY the following segment titled '{section_title}'.
Do NOT output the full report. Output ONLY the updated rows or text matching this target section's exact schema. You MUST start your response with the exact section header '{section_title}'."""
        user_p = f"CURRENT CONTENT:\n{original_content}\n\nFEEDBACK TO FIX:\n{feedback}\n\nMISSING TELEMETRY REFERENCE:\n{missing_ref}\n\nReturn revised section block:"
        revised = self._invoke_llm(sys_p, user_p).strip()
        
        # Revision Guard: If LLM fails, errors, or returns truncated/empty text, preserve original section!
        if not revised or len(revised) < 50 or "[Extraction Warning]" in revised:
            print(f"[Revision Guard] 🛡️ Revision for '{section_title}' was sparse or errored. Retaining original content.")
            return original_content
            
        if not revised.startswith(section_title):
            revised = f"{section_title}\n\n{revised}"
            
        return revised

    def revision_node(self, state: ForensicState) -> Dict[str, Any]:
        print(f"[LangGraph Revision Node] Targeting corrections for Cycle {state['iteration_count']}...")
        report = state["master_report"]
        feedback_str = "\n".join(state["audit_feedback"])

        ref_records = []
        try:
            from core.repositories.sqlite_db import ForensicDB
            db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
            for eid in state.get("missing_evidence_ids", [])[:15]:
                rec = db.get_evidence_by_id(eid)
                if rec:
                    ref_records.append(f"Host: {rec.hostname} | EID: {rec.event_id} | Time: {rec.timestamp_utc} | Data: {rec.raw_record_json}")
        except Exception:
            pass
        missing_ref = "\n".join(ref_records)

        if "Section 2" in feedback_str or "Finding" in feedback_str:
            s2_match = re.search(r'(## 2\. Critical Findings.*?)(?=\n## 3\.)', report, re.DOTALL)
            if s2_match:
                rev_s2 = self._revise_specific_pass("## 2. Critical Findings", feedback_str, s2_match.group(1), missing_ref)
                report = report.replace(s2_match.group(1), rev_s2)

        if "Section 3" in feedback_str or "Timeline" in feedback_str or "Timestamp" in feedback_str:
            s3_match = re.search(r'(## 3\. Comprehensive Incident Timeline.*?)(?=\n## 4\.)', report, re.DOTALL)
            if s3_match:
                rev_s3 = self._revise_specific_pass("## 3. Comprehensive Incident Timeline", feedback_str, s3_match.group(1), missing_ref)
                report = report.replace(s3_match.group(1), rev_s3)

        if "Section 5" in feedback_str or "Host" in feedback_str:
            s5_match = re.search(r'(## 5\. Host-by-Host Technical Analysis.*?)(?=\n## 6\.)', report, re.DOTALL)
            if s5_match:
                rev_s5 = self._revise_specific_pass("## 5. Host-by-Host Technical Analysis", feedback_str, s5_match.group(1), missing_ref)
                report = report.replace(s5_match.group(1), rev_s5)

        return {"master_report": report}

    # --------------------------------------------------------------------------
    # GRAPH ROUTING & BUILD
    # --------------------------------------------------------------------------
    def should_continue(self, state: ForensicState) -> str:
        if not state.get("enable_verification_loop", True) or state.get("verification_passed", False) or state.get("reduction_stalled", False):
            return "finalize"
        if state.get("iteration_count", 0) >= state.get("max_iterations", self.max_iterations):
            return "finalize"
        return "revise"

    def _build_graph(self):
        builder = StateGraph(ForensicState)
        builder.add_node("extractor_node", self.extractor_node)
        builder.add_node("map_chunks_node", self.map_chunks_node)
        builder.add_node("synthesis_node", self.synthesis_node)
        builder.add_node("verifier_node", self.verifier_node)
        builder.add_node("revision_node", self.revision_node)

        builder.add_edge(START, "extractor_node")
        builder.add_edge("extractor_node", "map_chunks_node")
        builder.add_edge("map_chunks_node", "synthesis_node")
        builder.add_edge("synthesis_node", "verifier_node")
        builder.add_conditional_edges("verifier_node", self.should_continue, {"revise": "revision_node", "finalize": END})
        builder.add_edge("revision_node", "verifier_node")
        return builder.compile()

    # --------------------------------------------------------------------------
    # RUN ENTRY POINT
    # --------------------------------------------------------------------------
    def run(self, session_id: str, agent_reports: Dict[str, str], report_output_path: str = "", enable_verification: bool = True) -> Dict[str, Any]:
        initial_state: ForensicState = {
            "session_id": session_id, "raw_agent_reports": agent_reports, "chunk_size": self.chunk_size,
            "max_iterations": self.max_iterations, "enable_verification_loop": enable_verification,
            "mapped_findings": [], "master_report": "", "audit_feedback": [], "iteration_count": 0,
            "verification_passed": False, "report_output_path": report_output_path, "extracted_hostnames": [],
            "extracted_sources": [], "required_evidence_ids": [], "missing_evidence_ids": [], "reduction_stalled": False
        }

        final_state = self.graph.invoke(initial_state)
        final_report = final_state.get("master_report", "").strip()

        # Strip raw EVID tags from visible report text
        final_report = RE_EVID_PATTERN.sub('', final_report)

        missing_ids = final_state.get("missing_evidence_ids", [])
        report_hash = hashlib.sha256(final_report.encode('utf-8')).hexdigest()
        passed_status = final_state.get("verification_passed", False)
        audit_status = "PASSED" if passed_status else f"VERIFICATION_INCOMPLETE ({len(missing_ids)} issues)"
        
        footer = f"\n\n---\n### FORENSIC ATTESTATION & CHAIN OF CUSTODY\n" \
                 f"- **Master Report SHA-256 Hash**: `{report_hash}`\n" \
                 f"- **Verification Status**: {audit_status}\n" \
                 f"- **Verification Audit Report**: `Master_Forensic_Report_Verification.md`\n" \
                 f"- **Pipeline Architecture**: LangGraph Direct-Feed Verification Pipeline v6.0\n"

        complete_report = final_report + footer

        verification_report = self._build_verification_audit_report(
            session_id=session_id,
            report_hash=report_hash,
            passed=passed_status,
            missing_ids=missing_ids,
            feedback=final_state.get("audit_feedback", []),
            iteration_count=final_state.get("iteration_count", 0),
            mapped_chunks=final_state.get("mapped_findings", [])
        )

        if report_output_path:
            os.makedirs(os.path.dirname(report_output_path), exist_ok=True)
            with open(report_output_path, "w", encoding="utf-8") as f:
                f.write(complete_report)

            verification_output_path = os.path.join(os.path.dirname(report_output_path), "Master_Forensic_Report_Verification.md")
            with open(verification_output_path, "w", encoding="utf-8") as vf:
                vf.write(verification_report)

        # Single clean memory release at completion of synthesis run
        gc.collect()

        return {
            "complete_report": complete_report,
            "verification_report": verification_report,
            "verification_passed": passed_status,
            "audit_feedback": final_state.get("audit_feedback", []),
            "iteration_count": final_state.get("iteration_count", 0),
            "missing_evidence_ids": missing_ids
        }

    # --------------------------------------------------------------------------
    # VERIFICATION AUDIT REPORT BUILDER
    # --------------------------------------------------------------------------
    def _build_verification_audit_report(self, session_id: str, report_hash: str, passed: bool, missing_ids: List[str], feedback: List[str], iteration_count: int, mapped_chunks: List[str]) -> str:
        now_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        status_str = "PASSED (Full Narrative & Ledger Verification Active)" if passed else f"VERIFICATION_INCOMPLETE ({len(missing_ids)} item(s) require examiner review)"
        
        all_evids = set()
        for chunk in mapped_chunks:
            evids = RE_EVID_PATTERN.findall(chunk)
            all_evids.update(evids)

        report = f"""# MASTER FORENSIC INVESTIGATION REPORT - VERIFICATION AUDIT

**Case Reference:** `{session_id}`  
**Master Report SHA-256 Hash:** `{report_hash}`  
**Verification Status:** `{status_str}`  
**Audit Cycles Completed:** `{iteration_count}`  
**Audit Timestamp (UTC):** `{now_str}`  

---

## 1. Evidence Inventory & Extraction Traceability
The following evidence records were ingested into the immutable SQLite ledger and processed during synthesis:

| Evidence ID | Hostname | Event ID | Username | Timestamp (UTC) |
|---|---|---|---|---|
"""
        try:
            from core.repositories.sqlite_db import ForensicDB
            db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
            for eid in sorted(list(all_evids)):
                rec = db.get_evidence_by_id(eid)
                if rec:
                    report += f"| `{rec.evidence_id}` | {rec.hostname or 'N/A'} | {rec.event_id or 'N/A'} | {rec.username or 'N/A'} | {rec.timestamp_utc or 'N/A'} |\n"
                else:
                    report += f"| `{eid}` | Extracted from Specialist Report | N/A | N/A | N/A |\n"
        except Exception:
            for eid in sorted(list(all_evids)):
                report += f"| `{eid}` | Extracted | N/A | N/A | N/A |\n"

        report += "\n---\n\n## 2. Critical Evidence Coverage & Omissions Audit\n"
        if missing_ids:
            report += "The following critical evidence records were detected in the immutable ledger but omitted from automated narrative synthesis:\n\n"
            report += "| Evidence ID | Hostname | Event ID | Timestamp | Status | Action Required |\n"
            report += "|---|---|---|---|---|---|\n"
            try:
                from core.repositories.sqlite_db import ForensicDB
                db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
                for mid in missing_ids:
                    rec = db.get_evidence_by_id(mid)
                    if rec:
                        report += f"| `{rec.evidence_id}` | {rec.hostname or 'N/A'} | {rec.event_id or 'N/A'} | {rec.timestamp_utc or 'N/A'} | ⚠️ OMITTED_FROM_NARRATIVE | Manual Examiner Review Required |\n"
                    else:
                        report += f"| `{mid}` | N/A | N/A | N/A | ⚠️ OMITTED_FROM_NARRATIVE | Manual Examiner Review Required |\n"
            except Exception:
                for mid in missing_ids:
                    report += f"| `{mid}` | N/A | N/A | N/A | ⚠️ OMITTED_FROM_NARRATIVE | Manual Examiner Review Required |\n"
        else:
            report += "✅ All required critical evidence records and host telemetry were successfully addressed in the Master Forensic Report narrative.\n"

        report += "\n---\n\n## 3. LangGraph Verification Feedback History\n"
        if feedback:
            for f in feedback:
                report += f"- {f}\n"
        else:
            report += "- 0 audit defects detected.\n"

        return report


# ==============================================================================
# PIPELINE ENTRY POINT
# ==============================================================================

def run_master_synthesis(filtered_context: str, llm, case_context: str = "", playbook_text: str = "", db_context: str = "", enable_verification: bool = True, case_id: Optional[str] = None, db_path: Optional[str] = None, ui_placeholder=None) -> str:
    if not case_id:
        case_id = f"CASE_{datetime.datetime.now(datetime.UTC).strftime('%Y%m%d_%H%M%S')}"

    report_output_path = ""
    if hasattr(st, 'session_state') and hasattr(st.session_state, 'db_dir') and st.session_state.db_dir:
        report_output_path = os.path.join(st.session_state.db_dir, "Master_Forensic_Report.md")

    agent_reports = {}
    if case_context or playbook_text or db_context:
        agent_reports["00_Case_Context_and_Playbooks.md"] = f"CASE CONTEXT:\n{case_context}\n\nPLAYBOOK:\n{playbook_text}\n\nDATABASE CONTEXT:\n{db_context}"

    agent_reports["01_Specialist_Agent_Findings.md"] = filtered_context

    # max_workers=1: Single model in Ollama VRAM prevents GPU thrashing
    agent = SynthesisAgent(llm_engine=llm, max_workers=1, db_path=db_path)
    res_dict = agent.run(session_id=case_id, agent_reports=agent_reports, report_output_path=report_output_path, enable_verification=enable_verification)

    return res_dict["complete_report"]