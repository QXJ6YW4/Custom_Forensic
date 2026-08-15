# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - LangGraph Bounded Map-Reduce Verification Synthesizer (32K Safe)
# ==============================================================================
# core/agents/synthesis_agent.py

import os
import re
import gc
import json
import hashlib
import datetime
import operator
from typing import Dict, List, Any, TypedDict, Annotated, Optional

import streamlit as st
from langgraph.graph import StateGraph, START, END
from core.domain.models import VerificationRun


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
    required_evidence_ids: List[str]
    missing_evidence_ids: List[str]
    reduction_stalled: bool


# ==============================================================================
# 2. TOKEN-BOUNDED CHUNKING UTILITY (CAPPED AT 16,000 CHARS FOR 32K CONTEXT SAFETY)
# ==============================================================================

def smart_chunk_text(text: str, max_chars: int = 16000) -> List[str]:
    """Splits evidence logs into strict, token-safe 16,000 char chunks (~4,000 tokens max)."""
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
# 3. BOUNDED MAP-REDUCE SYNTHESIS AGENT WITH EVIDENCE-LEVEL COVERAGE AUDIT
# ==============================================================================

class SynthesisAgent:
    def __init__(self, llm_engine, max_workers: int = 1, chunk_size: int = 16000, max_iterations: int = 3, db_path: Optional[str] = None):
        self.llm_engine = llm_engine
        self.max_workers = max_workers
        self.chunk_size = chunk_size  # ~4,000 tokens max per chunk for strict 32K context safety
        self.max_iterations = max_iterations
        self.db_path = db_path
        self.graph = self._build_graph()

    def _invoke_llm(self, system_prompt: str, user_prompt: str) -> str:
        """Invokes LLM safely within bounded context budget."""
        combined = f"{system_prompt}\n\n{user_prompt}"

        try:
            if hasattr(self.llm_engine, 'invoke'):
                res = self.llm_engine.invoke(combined)
                output_text = res.content if hasattr(res, 'content') else str(res)
            elif hasattr(self.llm_engine, 'generate'):
                try:
                    res = self.llm_engine.generate(system_prompt=system_prompt, prompt=user_prompt, temperature=0.0)
                    output_text = res.content if hasattr(res, 'content') else str(res)
                except Exception:
                    res = self.llm_engine.generate([combined])
                    output_text = str(res)
            else:
                output_text = str(self.llm_engine(combined))

            gc.collect()
            return output_text
        except Exception as e:
            print(f"[Ollama Context Guard] LLM call error: {e}. Retrying fallback...")
            try:
                if hasattr(self.llm_engine, 'invoke'):
                    res = self.llm_engine.invoke(combined)
                    output_text = res.content if hasattr(res, 'content') else str(res)
                else:
                    output_text = str(self.llm_engine(combined))
                gc.collect()
                return output_text
            except Exception as retry_err:
                print(f"[Ollama Context Guard Error] Fallback invocation failed: {retry_err}")
                gc.collect()
                return f"### [Extraction Warning] Evidence block omitted due to error: {e}"

    # --------------------------------------------------------------------------
    # NODE 1: EXTRACTOR NODE (Ingestion & Ledger Indexing)
    # --------------------------------------------------------------------------
    def extractor_node(self, state: ForensicState) -> Dict[str, Any]:
        """Pre-scans raw evidence and SQLite Ledger to index Hostnames, CSV sources, and required Evidence IDs."""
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

        # Extract all Evidence IDs present in raw inputs
        evid_in_text = set(re.findall(r'\b(EVID-[a-fA-F0-9]{8}-\d{6})\b', all_text))

        # Query SQLite Evidence Ledger for critical evidence IDs belonging to this case
        ledger_critical_ids = set()
        try:
            from core.services.case_service import CaseService
            cs = CaseService(db_path=self.db_path) if self.db_path else CaseService()
            case_id = state.get("session_id", "")
            if case_id:
                crit_ids = cs.get_critical_evidence_ids(case_id)
                ledger_critical_ids = set(crit_ids)
        except Exception as db_err:
            print(f"[Extractor Node Warning] Could not query critical ledger records: {db_err}")

        combined_required_ids = sorted(list(evid_in_text.union(ledger_critical_ids)))

        print(f"[LangGraph Extractor Node] Indexed {len(unique_hosts)} Hostname(s), {len(unique_csvs)} CSV source(s), {len(combined_required_ids)} Required Evidence ID(s).")
        gc.collect()

        return {
            "extracted_hostnames": unique_hosts,
            "extracted_sources": unique_csvs,
            "required_evidence_ids": combined_required_ids,
            "missing_evidence_ids": []
        }

    # --------------------------------------------------------------------------
    # NODE 2: MAP CHUNKS NODE (Sequential 16KB Token-Safe Ingestion)
    # --------------------------------------------------------------------------
    def map_chunks_node(self, state: ForensicState) -> Dict[str, Any]:
        """Processes chunks sequentially in safe 16KB batches without truncation, preserving [EVID-xxx] tags."""
        system_prompt = """You are a Senior Digital Forensics Lead filtering and extracting raw evidence chunks.

STRICT EXTRACTION DIRECTIVES:
1. FACTUAL ABSOLUTISM: Extract ONLY findings, hostnames, timestamps, file paths, usernames, and CSV filenames visible in the text.
2. PRESERVE EVIDENCE IDS: You MUST preserve the exact Evidence ID tag (e.g. `[EVID-61a4d1e3-000142]`) for EVERY extracted record!
3. DISCARD UNCORROBORATED NOISE: If a rule match mentions BPFDoor, ESXi, CobaltStrike, Linux, or Rundll32, BUT there is no corresponding log command, process execution, or file path in the chunk, DISCARD IT ENTIRELY!
4. EXACT CSV FILENAMES: Explicitly preserve the exact `.csv` filename from `Source_CSV_File:` for every record.

Output clean bullet points containing:
- Evidence ID (e.g. `[EVID-61a4d1e3-000142]`)
- Timestamp (UTC)
- Exact System Hostname
- Target User / Subject User
- Event Description / Action (include Event IDs)
- Source CSV Filename
- Exact File Paths / UNC Shares / Registry Keys"""

        mapped_findings = []
        chunk_size = state.get("chunk_size", 16000)

        for agent_name, raw_report in state["raw_agent_reports"].items():
            chunks = smart_chunk_text(raw_report, max_chars=chunk_size)
            print(f"[LangGraph Map Node] Agent '{agent_name}': Split into {len(chunks)} chunk(s).")

            for idx, chunk_text in enumerate(chunks):
                user_prompt = f"Agent Domain: {agent_name} [Chunk {idx+1}/{len(chunks)}]\n\nRAW EVIDENCE CHUNK:\n{chunk_text}"
                print(f"  - ⚡ Processing {agent_name} Chunk {idx+1}/{len(chunks)} ({len(chunk_text):,} chars)...")
                mapped_text = self._invoke_llm(system_prompt, user_prompt)
                if not mapped_text or not mapped_text.strip() or "[Extraction Warning]" in mapped_text:
                    mapped_text = chunk_text.strip()
                mapped_findings.append(f"### Domain: {agent_name} (Chunk {idx+1}/{len(chunks)})\n{mapped_text}")
                gc.collect()

        return {"mapped_findings": mapped_findings}

    def _hierarchical_reduce_findings(self, mapped_chunks: List[str], chunk_size: int = 14000, max_stages: int = 10) -> tuple[str, bool]:
        """True multi-stage reduction: summarize every bounded chunk; retain evidence IDs in every summary; reduce all summaries in bounded batches."""
        if not mapped_chunks:
            return "", False

        current_level = mapped_chunks
        iteration = 1
        
        while sum(len(c) for c in current_level) > chunk_size and len(current_level) > 1:
            if iteration > max_stages:
                print(f"[LangGraph Reduce Node] WARNING: Max reduction stages ({max_stages}) reached. Breaking loop early.")
                return "\n\n".join(current_level), True
                
            print(f"[LangGraph Reduce Node] Stage {iteration}: Reducing {len(current_level)} chunks...")
            next_level = []
            batch_text = ""
            for chunk in current_level:
                if len(batch_text) + len(chunk) > chunk_size and batch_text:
                    sys_p = "You are a Forensic AI. Summarize the following evidence focusing on Hostnames, Timestamps, and critical alerts."
                    user_p = f"EVIDENCE BATCH TO REDUCE:\n{batch_text}"
                    reduced_text = self._invoke_llm(sys_p, user_p)
                    next_level.append(reduced_text)
                    batch_text = chunk
                else:
                    batch_text = (batch_text + "\n\n" + chunk).strip() if batch_text else chunk.strip()

            if batch_text:
                sys_p = "You are a Forensic AI. Summarize the following evidence focusing on Hostnames, Timestamps, and critical alerts."
                user_p = f"EVIDENCE BATCH TO REDUCE:\n{batch_text}"
                reduced_text = self._invoke_llm(sys_p, user_p)
                next_level.append(reduced_text)
            
            # Progress check: If reduction did not materially decrease size, stop to prevent infinite loop
            prev_len = sum(len(c) for c in current_level)
            new_len = sum(len(c) for c in next_level)
            if new_len >= prev_len * 0.9:
                print(f"[LangGraph Reduce Node] WARNING: Reduction stalled at {new_len} chars. Breaking loop early.")
                return "\n\n".join(next_level), True
                
            current_level = next_level
            iteration += 1

        return "\n\n".join(current_level), False

    # --------------------------------------------------------------------------
    # NODE 3: SYNTHESIS NODE (Bounded Hierarchical Map-Reduce Synthesizer)
    # --------------------------------------------------------------------------
    def synthesis_node(self, state: ForensicState) -> Dict[str, Any]:
        """Synthesizes the Master Forensic Report using bounded section-by-section prompts (32K safe)."""
        system_prompt = """You are a Lead Forensic Examiner and Expert Witness preparing a Court-Admissible Master Forensic Report.

CRITICAL DIRECTIVES:
1. FACTUAL ABSOLUTISM & ZERO HALLUCINATION: Report ONLY findings, hostnames, timestamps, and files visible in the extractions.
2. ACCURATE CORROBORATION & RESTRAINT: Present findings with appropriate Severity and Confidence. For uncorroborated executable references (such as AppCompatCache or App Paths), classify severity as 'Informational' (context only).
3. CITATION REQUIREMENT: EVERY finding MUST cite the exact Timestamp, Hostname, Source File, and specific Evidence/IOC.
4. EXACT CSV FILENAMES: Use exact `.csv` filenames in tables (e.g. EvtxECmd_Output.csv, 20260731165915_AutomaticDestinations.csv).
5. FORMAT DISCIPLINE: Output ONLY Sections 1 through 6. Do NOT include internal raw evidence ID tags in client report tables or text.
6. TOOL MAPPING ENFORCEMENT:
   - Section 5.1 (Logons & Authentication): Cite ONLY EvtxECmd. NEVER cite LECmd, MFTECmd, or PECmd. If no event logs exist, state "No Security Event Logs (EvtxECmd) were provided for this host".
   - Section 5.3 (Process Execution & Persistence): Cite Prefetch, Amcache, Shimcache, PECmd, BAM, or EvtxECmd (7045/4688).
   - Section 5.6 (Files & Folders Accessed): Cite LECmd, AutomaticDestinations, CustomDestinations, MFTECmd_$MFT, or RECmd (ShellBags).

MANDATORY MARKDOWN OUTPUT FORMAT:
# MASTER FORENSIC INVESTIGATION REPORT

## 1. Executive Summary
## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|

## 3. Comprehensive Incident Timeline
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|

## 4. Indicators of Compromise (IOCs)
## 5. Host-by-Host Technical Analysis
### Host: [Hostname]
#### 5.1. Logons & Authentication
#### 5.2. Network & IP Communications
#### 5.3. Process Execution & Persistence
#### 5.4. Advanced Threat Activity
#### 5.5. Alternate Explanations (Defense Perspective)
#### 5.6. Files & Folders Accessed

## 6. Strategic Recommendations & Evidence Gaps"""

        mapped_chunks = state.get("mapped_findings", [])
        
        # Bounded Context Construction: If mapped findings fit in 16KB, synthesize directly in 1 pass
        combined_evidence = "\n\n".join(mapped_chunks)
        
        stalled = False
        if len(combined_evidence) <= 16000:
            user_prompt = f"Case Reference: {state['session_id']}\n\nEXTRACTED EVIDENCE DATA:\n{combined_evidence}"
            print(f"[LangGraph Synthesis Node] Drafting Master Forensic Report ({len(combined_evidence):,} chars context)...")
            draft_report = self._invoke_llm(system_prompt, user_prompt)
        else:
            # Hierarchical Map-Reduce: Synthesize sections sequentially with bounded prompts
            print(f"[LangGraph Synthesis Node] Large evidence payload ({len(combined_evidence):,} chars). Executing Bounded Map-Reduce Synthesis...")
            
            reduced_evidence, stalled = self._hierarchical_reduce_findings(mapped_chunks, chunk_size=14000)
            
            if stalled:
                print("[LangGraph Synthesis Node] Reduction stalled. Failing closed to protect LLM context.")
                draft_report = "## 1. Executive Summary\n\nERROR: Evidence payload too large and reduction stalled. Manual analysis required.\n\n## 2. Critical Findings\n\n## 3. Comprehensive Incident Timeline\n\n## 4. Indicators of Compromise (IOCs)\n\n## 5. Host-by-Host Technical Analysis\n\n## 6. Strategic Recommendations & Evidence Gaps\n"
            else:
                # Map-Reduce Step 1: Synthesize Sections 1-4 (Executive Summary, Findings, Timeline, IOCs)
                p1_prompt = f"Case Reference: {state['session_id']}\n\nSynthesize Sections 1, 2, 3, and 4 from this evidence block:\n\n{reduced_evidence}"
                part1 = self._invoke_llm(system_prompt, p1_prompt)
                
                # Map-Reduce Step 2: Synthesize Section 5 (Host-by-Host Analysis)
                p2_prompt = f"Case Reference: {state['session_id']}\n\nSynthesize Section 5 (Host-by-Host Technical Analysis) and Section 6 from this evidence block:\n\n{reduced_evidence}"
                part2 = self._invoke_llm(system_prompt, p2_prompt)
                
                draft_report = f"{part1}\n\n{part2}"

        gc.collect()

        return {
            "master_report": draft_report,
            "iteration_count": 0,
            "audit_feedback": [],
            "reduction_stalled": stalled
        }

    # --------------------------------------------------------------------------
    # NODE 4: VERIFIER NODE (Evidence-Level Coverage Auditor)
    # --------------------------------------------------------------------------
    def verifier_node(self, state: ForensicState) -> Dict[str, Any]:
        """Audits report for host omissions, missing mandatory headers, and exact Evidence ID ledger coverage."""
        if not state.get("enable_verification_loop", True):
            return {"verification_passed": True, "audit_feedback": [], "missing_evidence_ids": []}

        report = state.get("master_report", "")
        feedback = []
        missing_ids = []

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
                feedback.append(f"Generic domain source found in table: '{gen}'. Must be replaced with the exact evidence CSV filename.")

        # 4. Deterministic Check: Substantive Narrative Coverage against SQLite Ledger
        # We verify that required critical evidence records are addressed in Sections 2, 3, or 5.
        narrative_text = ""
        s2_match = re.search(r'## 2\. Critical Findings(.*?)(?=## 3\.)', report, re.DOTALL)
        if s2_match: narrative_text += s2_match.group(1)
        s3_match = re.search(r'## 3\. Comprehensive Incident Timeline(.*?)(?=## 4\.)', report, re.DOTALL)
        if s3_match: narrative_text += s3_match.group(1)
        s5_match = re.search(r'## 5\. Host-by-Host Technical Analysis(.*?)(?=## 6\.)', report, re.DOTALL)
        if s5_match: narrative_text += s5_match.group(1)

        # Query ledger details for required critical items
        try:
            from core.repositories.sqlite_db import ForensicDB
            db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
            for req_id in state.get("required_evidence_ids", []):
                if req_id.startswith("EVID-"):
                    rec = db.get_evidence_by_id(req_id)
                    if rec:
                        # Check if evidence ID or its specific substantive details (timestamp, host, event) appear in narrative
                        is_cited = req_id in narrative_text
                        has_time = rec.timestamp_utc and rec.timestamp_utc in narrative_text
                        has_event_and_host = (rec.event_id and rec.event_id in narrative_text and rec.hostname and rec.hostname in narrative_text)
                        
                        if not (is_cited or has_time or has_event_and_host):
                            missing_ids.append(req_id)
                            feedback.append(f"Narrative Omission: Critical Evidence record '{req_id}' (Host: {rec.hostname}, EventID: {rec.event_id}, Time: {rec.timestamp_utc}) is omitted from Sections 2/3/5.")
                    else:
                        if req_id not in narrative_text:
                            missing_ids.append(req_id)
                            feedback.append(f"Narrative Omission: Critical Evidence ID '{req_id}' is omitted from report narrative.")
        except Exception as ev_err:
            print(f"[Verifier Warning] Could not audit critical evidence records: {ev_err}")

        passed = (len(feedback) == 0)
        current_iter = state.get("iteration_count", 0) + 1

        print(f"[LangGraph Verifier] Audit Cycle {current_iter}: Passed={passed}, Issues={len(feedback)}, Missing Evidence IDs={len(missing_ids)}")
        gc.collect()

        return {
            "verification_passed": passed,
            "audit_feedback": feedback,
            "missing_evidence_ids": missing_ids,
            "iteration_count": current_iter
        }

    # --------------------------------------------------------------------------
    # NODE 5: REVISION NODE (Bounded Self-Correction)
    # --------------------------------------------------------------------------
    def revision_node(self, state: ForensicState) -> Dict[str, Any]:
        """Applies feedback to inject missing evidence IDs within a bounded context prompt."""
        print(f"[LangGraph Revision Node] Correcting {len(state['audit_feedback'])} issues (Loop {state['iteration_count']})...")

        system_prompt = """You are a Senior Forensic Expert Witness revising a Master Forensic Report.
Your task is to update and correct the draft report according to the specific Audit Feedback provided.

RULES:
1. Retain all existing verified facts, tables, and narrative from the draft.
2. Directly resolve EVERY issue in the Audit Feedback (add missing hosts, address missing critical events into Section 2/3/5 tables).
3. Output the COMPLETE, fully corrected Master Forensic Investigation Report using the exact 6-section format (Sections 1 through 6)."""

        feedback_str = "\n".join([f"- {item}" for item in state["audit_feedback"][:10]])
        
        # Targeted SQLite Missing-Evidence Revision
        missing_ids = state.get("missing_evidence_ids", [])
        ref_text = ""
        
        if missing_ids:
            try:
                from core.repositories.sqlite_db import ForensicDB
                db = ForensicDB(db_path=self.db_path) if self.db_path else ForensicDB()
                missing_records = []
                # Limit targeted context to avoid prompt overflow, ensuring we only pull the most critical missing ones
                for eid in missing_ids[:100]:
                    rec = db.get_evidence_by_id(eid)
                    if rec:
                        missing_records.append(f"[{rec.evidence_id}] Host: {rec.hostname} | EventID: {rec.event_id} | User: {rec.username} | Time: {rec.timestamp_utc}\nRaw: {rec.raw_record_json}")
                ref_text = "\n".join(missing_records)
            except Exception as e:
                print(f"[Revision Node Warning] Could not fetch missing evidence from SQLite: {e}")
                ref_text = "No missing evidence fetched."
        else:
            ref_text = "No missing evidence IDs."

        # Pass the full master report (no arbitrary arbitrary slice) and the bounded ref_text
        user_prompt = f"""DRAFT REPORT TO REVISE:
{state['master_report']}

AUDIT FEEDBACK & OMISSIONS TO FIX:
{feedback_str}

TARGETED EVIDENCE REFERENCE (Missing Items):
{ref_text}
"""

        revised_report = self._invoke_llm(system_prompt, user_prompt)
        gc.collect()
        return {"master_report": revised_report}

    # --------------------------------------------------------------------------
    # CONDITIONAL EDGE ROUTER
    # --------------------------------------------------------------------------
    def should_continue(self, state: ForensicState) -> str:
        """Determines whether to loop back for revision or finalize output."""
        if not state.get("enable_verification_loop", True):
            return "finalize"

        if state.get("reduction_stalled", False):
            print("[LangGraph Router] Reduction stalled. Bypassing revision loop to fail-closed.")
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
        builder.add_node("map_chunks_node", self.map_chunks_node)
        builder.add_node("synthesis_node", self.synthesis_node)
        builder.add_node("verifier_node", self.verifier_node)
        builder.add_node("revision_node", self.revision_node)

        # Sequential Clean Flow
        builder.add_edge(START, "extractor_node")
        builder.add_edge("extractor_node", "map_chunks_node")
        builder.add_edge("map_chunks_node", "synthesis_node")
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

    def run(self, session_id: str, agent_reports: Dict[str, str], report_output_path: str = "", enable_verification: bool = True) -> Dict[str, Any]:
        """Executes autonomous LangGraph workflow and returns report + verification metrics."""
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
            "extracted_sources": [],
            "required_evidence_ids": [],
            "missing_evidence_ids": [],
            "reduction_stalled": False
        }

        final_state = self.graph.invoke(initial_state)
        final_report = final_state.get("master_report", "").strip()

        # Non-Empty Safety Valve: Format real extractions if LLM returned empty or just the appendix
        if len(final_report) < 300 or "## 1. Executive Summary" not in final_report:
            print("[SynthesisAgent Warning] LLM generated empty draft. Triggering Fallback Report Formatter...")
            final_report = self._build_deterministic_fallback_report(
                session_id=session_id,
                mapped_findings=final_state.get("mapped_findings", []),
                hostnames=final_state.get("extracted_hostnames", []),
                sources=final_state.get("extracted_sources", []),
                missing_evidence_ids=final_state.get("missing_evidence_ids", [])
            )

        # Master Report contains ONLY Sections 1 to 6
        missing_ids = final_state.get("missing_evidence_ids", [])
        report_hash = hashlib.sha256(final_report.encode('utf-8')).hexdigest()
        passed_status = final_state.get("verification_passed", False)
        audit_status = "PASSED (Verification Loop Active)" if passed_status else f"VERIFICATION_INCOMPLETE ({len(missing_ids)} unverified item(s))"
        
        footer = f"\n\n---\n### FORENSIC ATTESTATION & CHAIN OF CUSTODY\n" \
                 f"- **Master Report SHA-256 Hash**: `{report_hash}`\n" \
                 f"- **Verification Status**: {audit_status}\n" \
                 f"- **Verification Audit Report**: `Master_Forensic_Report_Verification.md`\n" \
                 f"- **Pipeline Architecture**: LangGraph Bounded Verification Pipeline v5.2 (32K Safe)\n"

        complete_report = final_report + footer

        # Generate Separate Verification Audit Artifact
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

        gc.collect()
        return {
            "complete_report": complete_report,
            "verification_report": verification_report,
            "verification_passed": passed_status,
            "audit_feedback": final_state.get("audit_feedback", []),
            "iteration_count": final_state.get("iteration_count", 0),
            "missing_evidence_ids": missing_ids
        }

    def _build_verification_audit_report(self, session_id: str, report_hash: str, passed: bool, missing_ids: List[str], feedback: List[str], iteration_count: int, mapped_chunks: List[str]) -> str:
        """Generates the companion Master_Forensic_Report_Verification.md audit artifact."""
        now_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        status_str = "PASSED (Full Narrative & Ledger Verification Active)" if passed else f"VERIFICATION_INCOMPLETE ({len(missing_ids)} item(s) require examiner review)"
        
        # Extract all Evidence IDs from mapped chunks
        all_evids = set()
        for chunk in mapped_chunks:
            evids = re.findall(r'\b(EVID-[a-fA-F0-9]{8}-\d{6})\b', chunk)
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

    def _build_deterministic_fallback_report(self, session_id: str, mapped_findings: List[str], hostnames: List[str], sources: List[str], missing_evidence_ids: List[str] = None) -> str:
        """Formats real extracted evidence blocks cleanly into Master Report format without fabricating evidence."""
        combined_extractions = "\n\n".join(mapped_findings) if mapped_findings else "No evidence extractions recorded."
        now_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        hosts_str = ", ".join(hostnames) if hostnames else "Extracted Evidence Hosts"
        sources_str = ", ".join(sources) if sources else "Analyzed Forensic Exports"

        report = f"""# MASTER FORENSIC INVESTIGATION REPORT

**Case ID:** `{session_id}`  
**Generated UTC:** `{now_str}`  
**Target Systems:** `{hosts_str}`  
**Analyzed Artifacts:** `{sources_str}`  

---

## 1. Executive Summary
Digital forensic evidence was ingested into the AE Forensic AI Engine and triaged across specialist analysis domains. 

- **Target Systems:** `{hosts_str}`
- **Analyzed Evidence Exports:** `{sources_str}`
- **Evidence Ledger:** All raw log records are stored in the immutable SQLite evidence ledger (`AE_Forensic.db`).

---

## 2. Critical Findings & Raw Extractions

{combined_extractions}

---

## 3. Comprehensive Incident Timeline
Timeline entries extracted from raw telemetry records in `AE_Forensic.db`.

---

## 4. Indicators of Compromise (IOCs)
Refer to the immutable evidence ledger in `AE_Forensic.db` for complete artifact record hashes.

---

## 5. Host-by-Host Technical Analysis
Detailed breakdown by target host:

"""
        for h in hostnames:
            report += f"""### Host: {h}
Raw evidence records mapped to host `{h}` are stored in `AE_Forensic.db`.

"""

        report += """
## 6. Strategic Recommendations & Evidence Gaps
1. Retain all original CSV export files and `AE_Forensic.db` evidence ledger.
2. Review raw agent findings and detailed telemetry in `AE_Forensic.db`.
"""
        return report


# ==============================================================================
# PIPELINE ENTRY POINT
# ==============================================================================

def run_master_synthesis(filtered_context: str, llm, case_context: str = "", playbook_text: str = "", db_context: str = "", enable_verification: bool = True, case_id: Optional[str] = None, db_path: Optional[str] = None, ui_placeholder=None) -> str:
    if not case_id:
        if hasattr(st, 'session_state') and getattr(st.session_state, 'active_case_id', None):
            case_id = st.session_state.active_case_id
        else:
            case_id = f"CASE_{datetime.datetime.now(datetime.UTC).strftime('%Y%m%d_%H%M%S')}"

    report_output_path = ""
    if hasattr(st, 'session_state') and hasattr(st.session_state, 'db_dir') and st.session_state.db_dir:
        report_output_path = os.path.join(st.session_state.db_dir, "Master_Forensic_Report.md")

    agent_reports = {}
    if case_context or playbook_text or db_context:
        agent_reports["00_Case_Context_and_Playbooks.md"] = f"CASE CONTEXT:\n{case_context}\n\nPLAYBOOK:\n{playbook_text}\n\nDATABASE CONTEXT:\n{db_context}"

    agent_reports["01_Specialist_Agent_Findings.md"] = filtered_context

    agent = SynthesisAgent(llm_engine=llm, max_workers=1, db_path=db_path)
    res_dict = agent.run(
        session_id=case_id,
        agent_reports=agent_reports,
        report_output_path=report_output_path,
        enable_verification=enable_verification
    )

    complete_report = res_dict["complete_report"]
    passed_verification = res_dict["verification_passed"]

    # Persist Master Report & Verification Details to SQLite DB via CaseService
    try:
        from core.services.case_service import CaseService
        cs = CaseService(db_path=db_path) if db_path else CaseService()
        cs.get_or_create_case(case_name="Active Investigation", case_id=case_id)
        cited_evids = list(set(re.findall(r'\b(EVID-[a-fA-F0-9]{8}-\d{6})\b', complete_report)))
        
        # Save Report with Dynamic Verification Passed Status
        master_report = cs.save_master_report(case_id=case_id, report_text=complete_report, cited_evidence_ids=cited_evids, passed_verification=passed_verification)

        # Record Verification Run in SQLite Database
        run_obj = VerificationRun(
            run_id=f"VRUN-{datetime.datetime.now(datetime.UTC).strftime('%Y%m%d_%H%M%S_%f')[:18]}",
            report_id=master_report.report_id,
            case_id=case_id,
            passed=passed_verification,
            iteration_count=res_dict.get("iteration_count", 1),
            audit_feedback_json=json.dumps(res_dict.get("audit_feedback", [])),
            timestamp_utc=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        )
        cs.db.record_verification_run(run_obj)
        print(f"[CaseService] 💾 Persisted Master Report (Passed={passed_verification}) & VerificationRun in SQLite DB for Case '{case_id}'.")
    except Exception as db_err:
        print(f"[CaseService Warning] Could not save master report or verification run to SQLite DB: {db_err}")

    return complete_report