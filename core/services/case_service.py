# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Case & Evidence Service Layer
# ==============================================================================
# core/services/case_service.py

import os
import re
import json
import hashlib
import datetime
from typing import Dict, List, Any, Optional, Tuple

import polars as pl
import pandas as pd

from core.domain.models import Case, SourceFile, EvidenceRecord, Finding, MasterReport, VerificationRun
from core.repositories.sqlite_db import ForensicDB


class CaseService:
    """
    Application Service decoupling business logic from UI frameworks (Streamlit).
    Manages Case lifecycle, 100% full_df Evidence Ledger ingestion, Report versioning, and Finding Triage.
    """
    def __init__(self, db_path: str = "AE_Forensic.db"):
        self.db = ForensicDB(db_path=db_path)

    def compute_file_sha256(self, file_path: str) -> str:
        """Calculates SHA-256 hash for forensic evidence file."""
        if not os.path.exists(file_path):
            return "0" * 64
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def get_or_create_case(self, case_name: str = "Default_Forensic_Case", investigator: str = "Lead Examiner", case_id: Optional[str] = None) -> Case:
        """Retrieves or provisions a Case."""
        return self.db.create_case(case_name=case_name, investigator=investigator, case_id=case_id)

    def get_case(self, case_id: str) -> Optional[Case]:
        return self.db.get_case(case_id)

    def list_cases(self) -> List[Case]:
        return self.db.list_all_cases()

    def ingest_full_dataframe_to_ledger(
        self,
        case_id: str,
        file_path: str,
        df: Any,
        artifact_type: str = "UNKNOWN",
        encoding: str = "utf-8",
        delimiter: str = ",",
        original_filename: Optional[str] = None
    ) -> List[EvidenceRecord]:
        """
        Populates the Immutable Evidence Ledger from 100% of full_df IMMEDIATELY upon parsing.
        Calculates deterministic IDs: EVID-<sha256_prefix8>-<row_index>
        """
        file_sha256 = self.compute_file_sha256(file_path)
        raw_bname = original_filename or os.path.basename(file_path)
        filename = re.sub(r'^upload_[0-9a-fA-F]{6,12}_', '', raw_bname)
        file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        # 1. Register Source File Metadata
        source_file = SourceFile(
            file_sha256=file_sha256,
            case_id=case_id,
            filename=filename,
            file_size_bytes=file_size,
            encoding=encoding,
            delimiter=delimiter,
            artifact_type=artifact_type,
            ingestion_timestamp_utc=now_utc
        )
        self.db.insert_source_file(source_file)

        # 2. Convert Polars/Pandas DataFrame to Python List of Dictionaries
        if isinstance(df, pl.DataFrame):
            records_dict = df.to_dicts()
        elif isinstance(df, pd.DataFrame):
            records_dict = df.to_dict(orient="records")
        elif isinstance(df, list):
            records_dict = df
        else:
            records_dict = []

        sha256_prefix = file_sha256[:8]
        evidence_records: List[EvidenceRecord] = []

        for idx, row in enumerate(records_dict, start=1):
            # Deterministic Evidence ID: EVID-<file_sha256_prefix8>-<1-based_original_row_number>
            evidence_id = f"EVID-{sha256_prefix}-{idx:06d}"

            # Canonical JSON serialization of raw row data
            raw_record_json = json.dumps(row, default=str, sort_keys=True)

            # Record SHA-256 Hash
            record_sig = f"{case_id}|{file_sha256}|{idx}|{raw_record_json}"
            record_sha256 = hashlib.sha256(record_sig.encode("utf-8")).hexdigest()

            # Extract normalized fields (timestamp, hostname, username, event_id)
            ts_cand = (
                row.get("Standardized_Time")
                or row.get("TimeCreated")
                or row.get("LastModified")
                or row.get("SourceModified")
                or row.get("LastWriteTimestamp")
                or row.get("LastRun")
                or row.get("LastModifiedTimeUTC")
                or row.get("LastInteracted")
                or row.get("Created0x10")
                or row.get("Timestamp")
                or row.get("Date")
                or row.get("LinkDate")
            )
            ts_str = str(ts_cand).strip() if ts_cand is not None else "N/A"
            if not ts_str or ts_str.lower() in ("none", "null", "nan") or ts_str.startswith(("1970-01-01", "1969-12-31", "0000-00-00", "1601-01-01")):
                timestamp_utc = "N/A"
            else:
                timestamp_utc = ts_str

            hostname = str(row.get("Computer") or row.get("MachineID") or row.get("Hostname") or row.get("Host") or "N/A")
            if hostname in ("None", "null", ""):
                hostname = "N/A"

            event_id_val = row.get("EventId") or row.get("EventID") or row.get("event_id") or row.get("Event_ID") or row.get("EID") or row.get("EventCode")
            event_id = str(event_id_val) if event_id_val is not None and str(event_id_val).strip() not in ("", "None", "null") else None

            # Enforce Ground Rule EVTX Account Role Extraction when EventId is present
            username = "N/A"
            if event_id and event_id.isdigit():
                from core.utils import extract_evtx_account_roles
                line_repr = f"EventID: {event_id} | UserName: {row.get('UserName') or ''} | PayLoadData1: {row.get('PayloadData1') or ''}"
                roles = extract_evtx_account_roles(line_repr, event_id=int(event_id))
                p_u = roles.get("primary_user", "N/A")
                if p_u and p_u != "N/A":
                    username = p_u

            if username == "N/A":
                # Robust forensic user extraction for non-EVTX artifacts
                EXCLUSIONS = {
                    'system', 'local service', 'network service', 'n/a', 'target', 'user', 'member',
                    'dwm-1', 'dwm-2', 'dwm-3', 'umfd-0', 'umfd-1', 'none', 'null', 'local', 'service',
                    'anonymous logon', 'interactive', 'defaultaccount', 'defaultuser0', 'wdagutilityaccount',
                    'administrators', 'users', 'guests', 'iis_iusrs', 'dnsadmins', '-'
                }
                for u_field in ["TargetUserName", "SubjectUserName", "UserName", "User", "AccountName", "Account"]:
                    val = row.get(u_field)
                    if val and str(val).strip() not in ["", "-", "-\\-", "\\", "N/A", "null", "None"]:
                        clean_u = str(val).split("\\")[-1].split(" (")[0].strip()
                        if clean_u and clean_u.lower() not in EXCLUSIONS and not clean_u.endswith("$"):
                            username = clean_u
                            break

                if username == "N/A":
                    # Check user profile folder in raw data (e.g. C:\Users\Administrator\NTUSER.DAT)
                    path_match = re.search(r'[/\\]Users[/\\]([a-zA-Z0-9._-]+)', raw_record_json, re.I)
                    if path_match:
                        cand_p = path_match.group(1).strip()
                        if cand_p.lower() not in ['public', 'default', 'all users'] and cand_p.lower() not in EXCLUSIONS:
                            username = cand_p

            norm_fields = {
                "timestamp_utc": timestamp_utc,
                "hostname": hostname,
                "username": username,
                "event_id": event_id
            }

            ev_record = EvidenceRecord(
                evidence_id=evidence_id,
                record_sha256=record_sha256,
                source_file_sha256=file_sha256,
                case_id=case_id,
                original_row_number=idx,
                timestamp_utc=timestamp_utc,
                hostname=hostname,
                username=username,
                event_id=event_id,
                raw_record_json=raw_record_json,
                normalized_fields_json=json.dumps(norm_fields)
            )
            evidence_records.append(ev_record)

        # 3. Bulk Insert into Immutable Evidence Ledger
        self.db.insert_evidence_batch(evidence_records)
        print(f"[CaseService] 🛡️ Ingested 100% full_df to Immutable Ledger: {len(evidence_records)} records from '{filename}' (SHA256: {sha256_prefix}...)")

        import gc
        gc.collect()
        return evidence_records

    def get_case_evidence(self, case_id: str) -> List[EvidenceRecord]:
        return self.db.get_evidence_by_case(case_id)

    def get_source_files(self, case_id: str) -> List[SourceFile]:
        return self.db.get_source_files_by_case(case_id)

    def get_critical_evidence_records(self, case_id: str) -> List[EvidenceRecord]:
        """Returns critical evidence records for case coverage auditing."""
        return self.db.get_critical_evidence_by_case(case_id)

    def get_critical_evidence_ids(self, case_id: str) -> List[str]:
        """Returns a list of critical evidence IDs for case coverage auditing."""
        records = self.get_critical_evidence_records(case_id)
        return [r.evidence_id for r in records]

    def get_evidence_records_by_ids(self, evidence_ids: List[str], limit: int = 10, offset: int = 0) -> Tuple[List[EvidenceRecord], int]:
        """Returns paginated evidence records and total count."""
        return self.db.get_evidence_records_by_ids(evidence_ids, limit=limit, offset=offset)

    def insert_findings(self, case_id: str, findings: List[Finding]):
        """Persists structured findings and finding_evidence junction links."""
        self.get_or_create_case(case_name="Active Investigation", case_id=case_id)
        for finding in findings:
            finding.case_id = case_id
            self.db.insert_finding_with_evidence(finding)

    def update_finding_triage(
        self,
        finding_id: str,
        review_status: str,
        analyst_notes: str = "",
        reviewed_by: str = "Lead Forensic Examiner"
    ) -> bool:
        """Updates analyst triage status and notes on a finding."""
        return self.db.update_finding_review(
            finding_id=finding_id,
            review_status=review_status,
            analyst_notes=analyst_notes,
            reviewed_by=reviewed_by
        )

    def get_case_findings(self, case_id: str, review_status_filter: Optional[str] = None) -> List[Finding]:
        return self.db.get_findings_by_case(case_id, review_status_filter=review_status_filter)

    def get_finding_metrics(self, case_id: str) -> Dict[str, int]:
        return self.db.get_finding_metrics(case_id)

    def save_master_report(
        self,
        case_id: str,
        report_text: str,
        cited_evidence_ids: List[str] = None,
        passed_verification: bool = True,
        parent_report_id: Optional[str] = None,
        analyst_edited: bool = False
    ) -> MasterReport:
        """Saves a MasterReport version and links evidence citations."""
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        report_sha256 = hashlib.sha256(report_text.encode("utf-8")).hexdigest()
        report_id = f"RPT-{hashlib.sha256(f'{case_id}_{now_utc}'.encode('utf-8')).hexdigest()[:12]}"
        status = "PASSED" if passed_verification else "VERIFICATION_INCOMPLETE"

        # Determine version number based on previous reports
        history = self.db.get_report_history(case_id)
        current_version = (history[0].version + 1) if history else 1

        report = MasterReport(
            report_id=report_id,
            case_id=case_id,
            markdown_body=report_text,
            report_sha256=report_sha256,
            verification_status=status,
            created_at_utc=now_utc,
            version=current_version,
            parent_report_id=parent_report_id or (history[0].report_id if history else None),
            analyst_edited=analyst_edited,
            is_stale=False,
            last_sync_timestamp=now_utc
        )

        self.db.save_master_report_with_evidence(report, cited_evidence_ids or [])
        return report

    def get_latest_master_report(self, case_id: str) -> Optional[MasterReport]:
        return self.db.get_latest_master_report(case_id)

    def get_report_history(self, case_id: str) -> List[MasterReport]:
        return self.db.get_report_history(case_id)

    def sync_findings_from_report(self, case_id: str, report_text: str) -> List[Finding]:
        """
        Parses Section 2 Critical Findings table from the Master Forensic Report
        and persists them into the SQLite database for analyst triage.
        """
        if not report_text:
            return []

        # Find Section 2 table in report
        findings_to_insert = []
        in_table = False
        headers_found = False

        for line in report_text.splitlines():
            line_str = line.strip()
            if "## 2. Critical Findings" in line_str:
                in_table = True
                continue
            if in_table:
                if line_str.startswith("## ") and not line_str.startswith("## 2."):
                    break  # End of Section 2
                if line_str.startswith("|") and ("Finding Description" in line_str or "MITRE" in line_str):
                    headers_found = True
                    continue
                if line_str.startswith("|") and headers_found:
                    cols = [c.strip() for c in line_str.split("|")[1:-1]]
                    if not cols or all(set(c).issubset({'-', ':', ' '}) for c in cols):
                        continue  # Skip markdown separator row |:---|:---|
                    if len(cols) >= 5:
                        title = cols[0]
                        mitre = cols[1] if len(cols) > 1 else "N/A"
                        sev = cols[2].upper() if len(cols) > 2 else "MEDIUM"
                        endpoint = cols[3] if len(cols) > 3 else "Unknown"
                        source = cols[4] if len(cols) > 4 else "Unknown"
                        ts = cols[5] if len(cols) > 5 else "N/A"
                        evidence_details = cols[6] if len(cols) > 6 else ""
                        confidence = cols[7] if len(cols) > 7 else "HIGH"

                        # Standardize severity
                        if "HIGH" in sev:
                            sev = "HIGH"
                        elif "CRIT" in sev:
                            sev = "CRITICAL"
                        elif "MED" in sev:
                            sev = "MEDIUM"
                        elif "LOW" in sev:
                            sev = "LOW"
                        else:
                            sev = "INFORMATIONAL"

                        fnd_id = f"FND-{hashlib.sha256(f'{case_id}_{title}_{endpoint}'.encode('utf-8')).hexdigest()[:10]}"
                        desc = f"**Affected Endpoint:** `{endpoint}` | **Artifact Source:** `{source}` | **Observed Time:** `{ts}`\n\n**Corroborating Telemetry:** {evidence_details}"

                        finding = Finding(
                            finding_id=fnd_id,
                            case_id=case_id,
                            title=title,
                            description=desc,
                            severity=sev,
                            mitre_attack=mitre,
                            confidence=confidence,
                            review_status="UNREVIEWED",
                            evidence_ids=[]
                        )
                        findings_to_insert.append(finding)

        if findings_to_insert:
            self.insert_findings(case_id, findings_to_insert)

        return findings_to_insert
