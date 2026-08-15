# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Case & Evidence Service Layer
# ==============================================================================
# core/services/case_service.py

import os
import json
import hashlib
import datetime
from typing import Dict, List, Any, Optional

import polars as pl
import pandas as pd

from core.domain.models import Case, SourceFile, EvidenceRecord, Finding, MasterReport, VerificationRun
from core.repositories.sqlite_db import ForensicDB


class CaseService:
    """
    Application Service decoupling business logic from UI frameworks (Streamlit).
    Manages Case lifecycle, 100% full_df Evidence Ledger ingestion, and Report saving.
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

    def ingest_full_dataframe_to_ledger(
        self,
        case_id: str,
        file_path: str,
        df: Any,
        artifact_type: str = "UNKNOWN",
        encoding: str = "utf-8",
        delimiter: str = ","
    ) -> List[EvidenceRecord]:
        """
        Populates the Immutable Evidence Ledger from 100% of full_df IMMEDIATELY upon parsing.
        Calculates deterministic IDs: EVID-<sha256_prefix8>-<row_index>
        """
        file_sha256 = self.compute_file_sha256(file_path)
        filename = os.path.basename(file_path)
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
            timestamp_utc = str(row.get("TimeCreated") or row.get("Timestamp") or row.get("Date") or row.get("LinkDate") or "N/A")
            hostname = str(row.get("Computer") or row.get("MachineID") or row.get("Hostname") or row.get("Host") or "N/A")
            username = str(row.get("UserName") or row.get("User") or row.get("SubjectUserName") or row.get("TargetUserName") or "N/A")
            event_id_val = row.get("EventId") or row.get("EventID") or row.get("event_id") or row.get("Event_ID") or row.get("EID") or row.get("EventCode")
            event_id = str(event_id_val) if event_id_val else None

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

    def get_critical_evidence_records(self, case_id: str) -> List[EvidenceRecord]:
        """Returns critical evidence records for case coverage auditing."""
        return self.db.get_critical_evidence_by_case(case_id)

    def get_critical_evidence_ids(self, case_id: str) -> List[str]:
        """Returns a list of critical evidence IDs for case coverage auditing."""
        records = self.get_critical_evidence_records(case_id)
        return [r.evidence_id for r in records]

    def insert_findings(self, case_id: str, findings: List[Finding]):
        """Persists structured findings and finding_evidence junction links."""
        for finding in findings:
            finding.case_id = case_id
            self.db.insert_finding_with_evidence(finding)

    def save_master_report(self, case_id: str, report_text: str, cited_evidence_ids: List[str] = None, passed_verification: bool = True) -> MasterReport:
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        report_sha256 = hashlib.sha256(report_text.encode("utf-8")).hexdigest()
        report_id = f"RPT-{hashlib.sha256(f'{case_id}_{now_utc}'.encode('utf-8')).hexdigest()[:12]}"
        status = "PASSED" if passed_verification else "VERIFICATION_INCOMPLETE"

        report = MasterReport(
            report_id=report_id,
            case_id=case_id,
            markdown_body=report_text,
            report_sha256=report_sha256,
            verification_status=status,
            created_at_utc=now_utc
        )

        self.db.save_master_report_with_evidence(report, cited_evidence_ids or [])
        return report
