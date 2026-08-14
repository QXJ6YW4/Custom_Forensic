# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - LangGraph Autonomous Verification & Self-Correction Synthesizer
# ==============================================================================
# core/agents/synthesis_agent.py

import os
import re
import hashlib
import datetime
import operator
from typing import Dict, List, Any, TypedDict, Annotated

import streamlit as st
from langgraph.graph import StateGraph, START, END
from langgraph.types import Send


# ==============================================================================
# 1. STATE SCHEMAS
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


class ChunkMapState(TypedDict):
    """Payload for parallel chunk processing."""
    agent_name: str
    chunk_id: int
    total_chunks: int
    chunk_text: str


# ==============================================================================
# 2. TEXT CHUNKING UTILITY
# ==============================================================================

def smart_chunk_text(text: str, max_chars: int = 35000) -> List[str]:
    """Splits multi-megabyte evidence logs into safe chunk boundaries."""
    if not text or not text.strip():
        return []

    if len(text) <= max_chars:
        return [text.strip()]

    sections = [s for s in re.split(r'(?=\#\#\#\#\s+Host:|\#\#\#\s+Host:|\#\#\s+Host:)', text) if s.strip()]
    if len(sections) <= 1:
        sections = [p for p in text.split('\n\n') if p.strip()]

    chunks = []
    current_chunk = ""

    for sec in sections:
        if len(current_chunk) + len(sec) + 2 <= max_chars:
            current_chunk = (current_chunk + "\n\n" + sec).strip() if current_chunk else sec.strip()
        else:
            if current_chunk.strip():
                chunks.append(current_chunk.strip())
            if len(sec) > max_chars:
                paragraphs = [p for p in sec.split('\n\n') if p.strip()]
                temp = ""
                for p in paragraphs:
                    if len(temp) + len(p) + 2 <= max_chars:
                        temp = (temp + "\n\n" + p).strip() if temp else p.strip()
                    else:
                        if temp.strip():
                            chunks.append(temp.strip())
                        if len(p) > max_chars:
                            for i in range(0, len(p), max_chars):
                                chunks.append(p[i:i + max_chars].strip())
                            temp = ""
                        else:
                            temp = p.strip()
                if temp.strip():
                    current_chunk = temp.strip()
                else:
                    current_chunk = ""
            else:
                current_chunk = sec.strip()

    if current_chunk.strip():
        chunks.append(current_chunk.strip())

    return [c for c in chunks if c.strip()]


# ==============================================================================
# 3. SYNTHESIS AGENT WITH LANGGRAPH VERIFICATION LOOP
# ==============================================================================

class SynthesisAgent:
    def __init__(self, llm_engine, max_workers: int = 1, chunk_size: int = 35000, max_iterations: int = 3):
        self.llm_engine = llm_engine
        self.max_workers = max_workers
        self.chunk_size = chunk_size
        self.max_iterations = max_iterations
        self.graph = self._build_graph()

    def _invoke_llm(self, system_prompt: str, user_prompt: str) -> str:
        """Invokes LLM safely regardless of wrapper interface."""
        combined = f"{system_prompt}\n\n{user_prompt}"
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

    # --------------------------------------------------------------------------
    # NODE 1: EXTRACTOR NODE (Ingestion & Dispatching)
    # --------------------------------------------------------------------------
    def extractor_node(self, state: ForensicState) -> Dict[str, Any]:
        """Pre-scans raw evidence to build reference index of all Hostnames and CSV sources."""
        all_text = " ".join(state["raw_agent_reports"].values())

        # Regex extract all unique valid hostnames
        host_matches = re.findall(r'(?:Computer|MachineID|Hostname|Host):\s*([a-zA-Z0-9_\-\.]+)', all_text, re.IGNORECASE)
        unique_hosts = sorted(list(set([
            h.strip() for h in host_matches 
            if not h.lower().endswith('.csv') and len(h) > 2 and h.lower() not in ['n/a', 'unknown_host', 'unspecified']
        ])))

        # Regex extract all unique source CSV filenames
        csv_matches = re.findall(r'(?:Source_CSV_File|Source File):\s*([a-zA-Z0-9_\-\.]+\.csv)', all_text, re.IGNORECASE)
        unique_csvs = sorted(list(set(csv_matches)))

        print(f"[LangGraph Extractor Node] Indexed {len(unique_hosts)} unique Hostname(s) and {len(unique_csvs)} CSV source(s).")
        return {
            "extracted_hostnames": unique_hosts,
            "extracted_sources": unique_csvs
        }

    def route_chunks(self, state: ForensicState) -> List[Send]:
        """Dispatches chunks to parallel map workers."""
        sends = []
        for agent_name, raw_report in state["raw_agent_reports"].items():
            chunks = smart_chunk_text(raw_report, max_chars=state.get("chunk_size", 35000))
            for idx, chunk_text in enumerate(chunks):
                sends.append(
                    Send(
                        "map_chunk_node",
                        {
                            "agent_name": agent_name,
                            "chunk_id": idx + 1,
                            "total_chunks": len(chunks),
                            "chunk_text": chunk_text
                        }
                    )
                )
        return sends

    def map_chunk_node(self, state: ChunkMapState) -> Dict[str, Any]:
        """Normalizes individual chunks and strips uncorroborated noise."""
        system_prompt = """You are a Senior Digital Forensics Lead filtering and extracting raw evidence chunks.

STRICT EXTRACTION DIRECTIVES:
1. FACTUAL ABSOLUTISM: Extract ONLY findings, hostnames, timestamps, file paths, usernames, and CSV filenames visible in the text.
2. DISCARD UNCORROBORATED NOISE: If a rule match mentions BPFDoor, ESXi, CobaltStrike, Linux, or Rundll32, BUT there is no corresponding log command, process execution, or file path in the chunk, DISCARD IT ENTIRELY!
3. DISAMBIGUATE HOSTNAMES VS CSV FILENAMES:
   - Hostnames come from "Computer:", "MachineID:", or "Hostname:" (e.g., citadel-dc01, desktop-sdn1rpt, WIN-E0PO207ERMD).
   - CSV Filenames come from "Source_CSV_File:" ending in .csv (e.g., 20260731165915_AutomaticDestinations.csv, EvtxECmd_Output.csv).
   - NEVER use a CSV filename as a Hostname!
4. EXACT CSV FILENAMES: Explicitly preserve the exact `.csv` filename from `Source_CSV_File:` for every record.

Output clean bullet points containing:
- Timestamp (UTC)
- Exact System Hostname
- Target User / Subject User
- Event Description / Action (include Event IDs)
- Source CSV Filename
- Exact File Paths / UNC Shares / Registry Keys"""

        user_prompt = f"Agent Domain: {state['agent_name']} [Chunk {state['chunk_id']}/{state['total_chunks']}]\n\nRAW EVIDENCE CHUNK:\n{state['chunk_text']}"
        mapped_text = self._invoke_llm(system_prompt, user_prompt)

        return {"mapped_findings": [f"### Domain: {state['agent_name']} (Chunk {state['chunk_id']})\n{mapped_text}"]}

    # --------------------------------------------------------------------------
    # NODE 2: SYNTHESIS NODE (Generates Draft Report)
    # --------------------------------------------------------------------------
    def synthesis_node(self, state: ForensicState) -> Dict[str, Any]:
        """Generates the initial draft of the Master Forensic Report."""
        system_prompt = """You are a Lead Forensic Examiner and Expert Witness preparing a Court-Admissible Master Forensic Report.

CRITICAL EXPERT WITNESS REASONING DIRECTIVES (STRICT COMPLIANCE REQUIRED):
1. FACTUAL ABSOLUTISM & ZERO HALLUCINATION: You must ONLY report findings, hostnames, timestamps, file paths, and usernames explicitly visible in the provided extractions.
2. CORROBORATION REQUIREMENT: If a rule match mentions Linux, ESXi, CobaltStrike, or Rundll32, BUT the provided extractions contain NO such commands, files, or telemetry, YOU MUST DISCARD THOSE RULE MATCHES AS UNCORROBORATED NOISE!
3. ADHERE STRICTLY TO SUPPLIED LOG TYPES: Focus 100% on supplied evidence artifacts. Do NOT invent Windows services, Linux rootkits, or ESXi commands that are not in the logs!
4. RECONSTRUCT REAL DATA: State actual Hostnames (e.g., citadel-dc01), actual File Paths (e.g., \\\\CITADEL-DC01\\\\FileShare\\\\), and actual File Names (e.g., Thoughts.txt, Plans.txt, loot.zip, Portal_gun.png).
5. STRICT HOSTNAME VS FILENAME DISAMBIGUATION:
   - Hostnames: citadel-dc01, desktop-sdn1rpt, WIN-E0PO207ERMD.
   - CSV Filenames: 20260731165915_AutomaticDestinations.csv, EvtxECmd_Output.csv, ShellBags.csv.
   - NEVER USE CSV FILENAMES AS HOSTNAMES!
6. SEPARATION OF FACT AND INFERENCE: Clearly distinguish between Direct Evidence and Analyst Inference.
7. MITRE ATT&CK: Map all verified malicious behaviors to corresponding MITRE ATT&CK Tactics and Techniques.
8. CITATION REQUIREMENT: EVERY claim or finding MUST be accompanied by the exact Timestamp and Source File.
9. EXACT EVIDENCE CSV FILENAME IN SOURCE COLUMN MANDATE:
   - In Section 2, Section 3, and Section 4, the "Source File" column MUST contain the exact evidence CSV filename. NEVER write generic names like "EVTX" or "LNK_JUMPLIST"!

MANDATORY MARKDOWN OUTPUT FORMAT:

# MASTER FORENSIC INVESTIGATION REPORT

## 1. Executive Summary
Provide a high-level overview of the incident. Categorize threat type, confirmed Dwell Time and Breakout Time, and state limitations of the current evidence.

## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|

## 3. Comprehensive Incident Timeline
Construct a minute-by-minute timeline using ONLY exact timestamps from the logs. Structure strictly as a clean 5-column table:
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|

## 4. Indicators of Compromise (IOCs)
List all identified actionable IOCs (IP Addresses, File Paths, Hashes, Registry Keys) and associated TTPs.

## 5. Host-by-Host Technical Analysis
Create a dedicated section for EVERY unique Hostname/Computer Name found in the logs (e.g. citadel-dc01, desktop-sdn1rpt, WIN-E0PO207ERMD).

### Host: [Insert Hostname Here]
#### 5.1. Logons & Authentication
#### 5.2. Network & IP Communications
#### 5.3. Process Execution & Persistence
#### 5.4. Advanced Threat Activity
#### 5.5. Alternate Explanations (Defense Perspective)
#### 5.6. Files & Folders Accessed

## 6. Strategic Recommendations & Evidence Gaps
List specific missing logs, memory dumps, or forensic artifacts required to confirm unverified hypotheses."""

        combined_evidence = "\n\n--- EXTRACTED EVIDENCE BLOCK ---\n\n".join(state["mapped_findings"])
        user_prompt = f"Case Reference: {state['session_id']}\n\nEXTRACTED EVIDENCE DATA:\n{combined_evidence}"

        print("[LangGraph Synthesis Node] Drafting initial Master Forensic Report...")
        draft_report = self._invoke_llm(system_prompt, user_prompt)
        return {
            "master_report": draft_report,
            "iteration_count": 0,
            "audit_feedback": []
        }

    # --------------------------------------------------------------------------
    # NODE 3: VERIFIER NODE (Completeness & Provenance Auditor)
    # --------------------------------------------------------------------------
    def verifier_node(self, state: ForensicState) -> Dict[str, Any]:
        """Audits the generated report for host omissions, missing events, and format adherence."""
        if not state.get("enable_verification_loop", True):
            return {"verification_passed": True, "audit_feedback": []}

        report = state.get("master_report", "")
        feedback = []

        # 1. Deterministic Check: Mandatory Section Headers
        required_headers = [
            "## 1. Executive Summary",
            "## 2. Critical Findings",
            "## 3. Comprehensive Incident Timeline",
            "## 4. Indicators of Compromise (IOCs)",
            "## 5. Host-by-Host Technical Analysis",
            "## 6. Strategic Recommendations & Evidence Gaps"
        ]
        for header in required_headers:
            if header not in report:
                feedback.append(f"Missing mandatory section header: '{header}'.")

        # 2. Deterministic Check: Host Coverage in Section 5
        for host in state.get("extracted_hostnames", []):
            host_pattern = re.compile(rf'###\s+Host:\s+{re.escape(host)}', re.IGNORECASE)
            if not host_pattern.search(report):
                feedback.append(f"Host omission in Section 5: '### Host: {host}' section is missing from Host-by-Host Technical Analysis.")

        # 3. Deterministic Check: Generic Source Names Disallowed in Tables
        generic_sources = ["EVTX", "LNK_JUMPLIST", "Registry & Shellbags", "MFT", "Execution", "Security Logs"]
        for gen in generic_sources:
            if re.search(rf'\|\s*{re.escape(gen)}\s*\|', report):
                feedback.append(f"Generic domain source found in table: '{gen}'. Must be replaced with the exact evidence CSV filename (e.g. 20260731165915_AutomaticDestinations.csv, EvtxECmd_Output.csv).")

        # 3b. Deterministic Check: Evidence ID Citation & Active Case Ownership Audit
        cited_evids = re.findall(r'\b(EVID-[a-fA-F0-9]{8}-\d{6})\b', report)
        if cited_evids:
            try:
                from core.repositories.sqlite_db import ForensicDB
                db = ForensicDB()
                case_id = state.get("session_id", "")
                for eid in cited_evids:
                    rec = db.get_evidence_by_id(eid)
                    if not rec:
                        feedback.append(f"Invalid Evidence ID citation: '{eid}' does not exist in the Evidence Ledger.")
                    elif case_id and rec.case_id != case_id and rec.case_id != "CASE_ACTIVE":
                        feedback.append(f"Cross-Case Evidence ID Violation: '{eid}' belongs to Case '{rec.case_id}', not active Case '{case_id}'.")
            except Exception as ev_err:
                print(f"[Verifier Warning] Could not check evidence ID ownership: {ev_err}")

        # 4. LLM Semantic Completeness Check
        verifier_prompt = f"""You are a Lead Forensic Auditor verifying this Draft Forensic Report against raw findings.

CHECK THE REPORT FOR THESE OMISSIONS:
1. Are all critical security events from extractions (Logon EID 4624/4625/4672, Service Installs EID 7045, Process Creations EID 4688, WMI EID 5861, LNK Network share accesses) present in Section 3 Timeline?
2. Did any section summarize when it should have maintained specific technical rows?
3. Are all 5.1 through 5.6 subsections filled out for each host in Section 5?

DRAFT REPORT:
{report[:10000]}

If the report is complete and has zero omissions, reply with 'VERIFICATION_PASSED'.
Otherwise, return a bulleted list of SPECIFIC items that need to be added or fixed."""

        llm_verdict = self._invoke_llm(
            system_prompt="You are a strict digital forensic verification auditor.",
            user_prompt=verifier_prompt
        )

        if "VERIFICATION_PASSED" not in llm_verdict and len(llm_verdict.strip()) > 30:
            feedback.append(f"Semantic Audit Findings:\n{llm_verdict.strip()}")

        passed = (len(feedback) == 0)
        current_iter = state.get("iteration_count", 0) + 1

        print(f"[LangGraph Verifier] Cycle {current_iter}: Passed={passed}, Issues Found={len(feedback)}")

        return {
            "verification_passed": passed,
            "audit_feedback": feedback,
            "iteration_count": current_iter
        }

    # --------------------------------------------------------------------------
    # NODE 4: REVISION NODE (Targeted Self-Correction)
    # --------------------------------------------------------------------------
    def revision_node(self, state: ForensicState) -> Dict[str, Any]:
        """Applies feedback to correct omissions and regenerate the report."""
        print(f"[LangGraph Revision Node] Correcting {len(state['audit_feedback'])} issues (Loop {state['iteration_count']})...")

        system_prompt = """You are a Senior Forensic Expert Witness revising a Master Forensic Report.
Your task is to update and correct the draft report according to the specific Audit Feedback provided.

RULES:
1. Retain all existing verified facts, tables, and narrative from the draft.
2. Directly resolve EVERY issue in the Audit Feedback (add missing hosts, expand timeline entries, correct source CSV names).
3. Output the COMPLETE, fully corrected Master Forensic Investigation Report using the exact 6-section format."""

        feedback_str = "\n".join([f"- {item}" for item in state["audit_feedback"]])
        user_prompt = f"""DRAFT REPORT TO REVISE:
{state['master_report']}

AUDIT FEEDBACK & OMISSIONS TO FIX:
{feedback_str}

RAW EXTRACTIONS REFERENCE:
{"\n".join(state['mapped_findings'])[:15000]}
"""

        revised_report = self._invoke_llm(system_prompt, user_prompt)
        return {"master_report": revised_report}

    # --------------------------------------------------------------------------
    # CONDITIONAL EDGE ROUTER
    # --------------------------------------------------------------------------
    def should_continue(self, state: ForensicState) -> str:
        """Determines whether to loop back for revision or finalize output."""
        if not state.get("enable_verification_loop", True):
            return "finalize"

        if state.get("verification_passed", False):
            return "finalize"

        if state.get("iteration_count", 0) >= state.get("max_iterations", self.max_iterations):
            print(f"[LangGraph Router] Max iterations reached ({state['iteration_count']}). Finalizing.")
            return "finalize"

        return "revise"

    # --------------------------------------------------------------------------
    # BUILD STATE GRAPH
    # --------------------------------------------------------------------------
    def _build_graph(self):
        builder = StateGraph(ForensicState)

        # Add Nodes
        builder.add_node("extractor_node", self.extractor_node)
        builder.add_node("map_chunk_node", self.map_chunk_node)
        builder.add_node("synthesis_node", self.synthesis_node)
        builder.add_node("verifier_node", self.verifier_node)
        builder.add_node("revision_node", self.revision_node)

        # Flow from START -> extractor_node
        builder.add_edge(START, "extractor_node")

        # Map-Reduce parallel fan-out via Send API
        builder.add_conditional_edges("extractor_node", self.route_chunks, ["map_chunk_node"])
        builder.add_edge("map_chunk_node", "synthesis_node")
        builder.add_edge("synthesis_node", "verifier_node")

        # Cyclic Verification & Revision Loop
        builder.add_conditional_edges(
            "verifier_node",
            self.should_continue,
            {
                "revise": "revision_node",
                "finalize": END
            }
        )
        builder.add_edge("revision_node", "verifier_node")

        return builder.compile()

    def run(self, session_id: str, agent_reports: Dict[str, str], report_output_path: str = "", enable_verification: bool = True) -> str:
        """Executes the autonomous LangGraph workflow."""
        initial_state: ForensicState = {
            "session_id": session_id,
            "raw_agent_reports": agent_reports,
            "chunk_size": self.chunk_size,
            "max_iterations": self.max_iterations,
            "enable_verification_loop": enable_verification,
            "mapped_findings": [],
            "master_report": "",
            "audit_feedback": [],
            "iteration_count": 0,
            "verification_passed": False,
            "report_output_path": report_output_path,
            "extracted_hostnames": [],
            "extracted_sources": []
        }

        final_state = self.graph.invoke(initial_state)
        final_report = final_state["master_report"]

        # Append Chain of Custody / Cryptographic Proof Footer
        report_hash = hashlib.sha256(final_report.encode('utf-8')).hexdigest()
        audit_status = "PASSED (Autonomous Verification Loop Active)" if final_state.get("verification_passed") else f"COMPLETED ({final_state.get('iteration_count', 0)} verification cycles)"
        
        footer = f"\n\n---\n### FORENSIC ATTESTATION & CHAIN OF CUSTODY\n" \
                 f"- **Master Report SHA-256 Hash**: `{report_hash}`\n" \
                 f"- **Verification Status**: {audit_status}\n" \
                 f"- **Pipeline Architecture**: LangGraph Stateful Cyclic Verification Pipeline v5.0\n"

        complete_report = final_report + footer

        if report_output_path:
            os.makedirs(os.path.dirname(report_output_path), exist_ok=True)
            with open(report_output_path, "w", encoding="utf-8") as f:
                f.write(complete_report)

        return complete_report


# ==============================================================================
# PIPELINE ENTRY POINT
# ==============================================================================

def run_master_synthesis(filtered_context: str, llm, case_context: str = "", playbook_text: str = "", db_context: str = "", enable_verification: bool = True, ui_placeholder=None) -> str:
    session_id = f"session_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
    report_output_path = ""
    if hasattr(st, 'session_state') and hasattr(st.session_state, 'db_dir') and st.session_state.db_dir:
        report_output_path = os.path.join(st.session_state.db_dir, "Master_Forensic_Report.md")

    agent_reports = {}
    if case_context or playbook_text or db_context:
        agent_reports["00_Case_Context_and_Playbooks.md"] = f"CASE CONTEXT:\n{case_context}\n\nPLAYBOOK:\n{playbook_text}\n\nDATABASE CONTEXT:\n{db_context}"

    agent_reports["01_Specialist_Agent_Findings.md"] = filtered_context

    agent = SynthesisAgent(llm_engine=llm, max_workers=1)
    return agent.run(
        session_id=session_id,
        agent_reports=agent_reports,
        report_output_path=report_output_path,
        enable_verification=enable_verification
    )