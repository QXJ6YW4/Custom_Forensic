# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - SQLite Repository Layer with Immutability Triggers
# ==============================================================================
# core/repositories/sqlite_db.py

import os
import sqlite3
import json
import hashlib
import datetime
from typing import Dict, List, Any, Optional

from core.domain.models import Case, SourceFile, EvidenceRecord, Finding, MasterReport, VerificationRun


class ForensicDB:
    """
    SQLite Repository Manager enforcing database-level immutability,
    relational junction tables, and WAL concurrency mode.
    """
    def __init__(self, db_path: str = "AE_Forensic.db"):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        """Initializes database schema and immutability triggers."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # 1. Cases Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                case_name TEXT NOT NULL,
                investigator TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                status TEXT NOT NULL
            );
            """)

            # 2. Source Files Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS source_files (
                file_sha256 TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                encoding TEXT NOT NULL,
                delimiter TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                ingestion_timestamp_utc TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            );
            """)

            # 3. Evidence Ledger Table (Immutable)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS evidence_ledger (
                evidence_id TEXT PRIMARY KEY,
                record_sha256 TEXT NOT NULL UNIQUE,
                source_file_sha256 TEXT NOT NULL,
                case_id TEXT NOT NULL,
                original_row_number INTEGER NOT NULL,
                timestamp_utc TEXT NOT NULL,
                hostname TEXT NOT NULL,
                username TEXT NOT NULL,
                event_id TEXT,
                raw_record_json TEXT NOT NULL,
                normalized_fields_json TEXT NOT NULL,
                FOREIGN KEY (source_file_sha256) REFERENCES source_files(file_sha256) ON DELETE RESTRICT,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
                UNIQUE(source_file_sha256, original_row_number)
            );
            """)

            # Database-Level Immutability Triggers for Evidence Ledger
            cursor.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_evidence_update
            BEFORE UPDATE ON evidence_ledger
            BEGIN
                SELECT RAISE(ABORT, 'Evidence ledger is immutable and cannot be updated');
            END;
            """)

            cursor.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_evidence_delete
            BEFORE DELETE ON evidence_ledger
            BEGIN
                SELECT RAISE(ABORT, 'Evidence ledger is immutable and cannot be deleted');
            END;
            """)

            # 4. Findings Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                mitre_attack TEXT NOT NULL,
                confidence TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            );
            """)

            # 5. Finding-Evidence Relational Junction Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS finding_evidence (
                finding_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                PRIMARY KEY (finding_id, evidence_id),
                FOREIGN KEY (finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE,
                FOREIGN KEY (evidence_id) REFERENCES evidence_ledger(evidence_id) ON DELETE RESTRICT
            );
            """)

            # 6. Master Reports Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS master_reports (
                report_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                markdown_body TEXT NOT NULL,
                report_sha256 TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            );
            """)

            # 7. Report-Evidence Relational Junction Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS report_evidence (
                report_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                PRIMARY KEY (report_id, evidence_id),
                FOREIGN KEY (report_id) REFERENCES master_reports(report_id) ON DELETE CASCADE,
                FOREIGN KEY (evidence_id) REFERENCES evidence_ledger(evidence_id) ON DELETE RESTRICT
            );
            """)

            # 8. Verification Runs Table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS verification_runs (
                run_id TEXT PRIMARY KEY,
                report_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                passed INTEGER NOT NULL,
                iteration_count INTEGER NOT NULL,
                audit_feedback_json TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                FOREIGN KEY (report_id) REFERENCES master_reports(report_id) ON DELETE CASCADE,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
            );
            """)

            conn.commit()

    # --------------------------------------------------------------------------
    # CASE OPERATIONS
    # --------------------------------------------------------------------------
    def create_case(self, case_name: str, investigator: str = "Lead Forensic Examiner", case_id: Optional[str] = None) -> Case:
        """Creates or retrieves a case."""
        if not case_id:
            now_str = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            case_id = f"CASE-{now_str}"

        created_at = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        case = Case(case_id=case_id, case_name=case_name, investigator=investigator, created_at_utc=created_at, status="ACTIVE")

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR IGNORE INTO cases (case_id, case_name, investigator, created_at_utc, status)
            VALUES (?, ?, ?, ?, ?);
            """, (case.case_id, case.case_name, case.investigator, case.created_at_utc, case.status))
            conn.commit()

        return case

    def get_case(self, case_id: str) -> Optional[Case]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?;", (case_id,)).fetchone()
            if row:
                return Case(
                    case_id=row["case_id"],
                    case_name=row["case_name"],
                    investigator=row["investigator"],
                    created_at_utc=row["created_at_utc"],
                    status=row["status"]
                )
        return None

    # --------------------------------------------------------------------------
    # SOURCE FILE OPERATIONS
    # --------------------------------------------------------------------------
    def insert_source_file(self, source_file: SourceFile):
        with self._get_connection() as conn:
            conn.execute("""
            INSERT OR IGNORE INTO source_files (
                file_sha256, case_id, filename, file_size_bytes, encoding, delimiter, artifact_type, ingestion_timestamp_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                source_file.file_sha256,
                source_file.case_id,
                source_file.filename,
                source_file.file_size_bytes,
                source_file.encoding,
                source_file.delimiter,
                source_file.artifact_type,
                source_file.ingestion_timestamp_utc
            ))
            conn.commit()

    # --------------------------------------------------------------------------
    # EVIDENCE LEDGER OPERATIONS (Bulk Idempotent Ingestion)
    # --------------------------------------------------------------------------
    def insert_evidence_batch(self, records: List[EvidenceRecord]):
        """Idempotent bulk insertion of EvidenceRecord items."""
        if not records:
            return

        batch_tuples = [
            (
                r.evidence_id,
                r.record_sha256,
                r.source_file_sha256,
                r.case_id,
                r.original_row_number,
                r.timestamp_utc,
                r.hostname,
                r.username,
                r.event_id,
                r.raw_record_json,
                r.normalized_fields_json
            )
            for r in records
        ]

        with self._get_connection() as conn:
            conn.executemany("""
            INSERT OR IGNORE INTO evidence_ledger (
                evidence_id, record_sha256, source_file_sha256, case_id, original_row_number,
                timestamp_utc, hostname, username, event_id, raw_record_json, normalized_fields_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, batch_tuples)
            conn.commit()

    def get_evidence_by_case(self, case_id: str) -> List[EvidenceRecord]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM evidence_ledger WHERE case_id = ? ORDER BY original_row_number ASC;", (case_id,)).fetchall()
            return [
                EvidenceRecord(
                    evidence_id=r["evidence_id"],
                    record_sha256=r["record_sha256"],
                    source_file_sha256=r["source_file_sha256"],
                    case_id=r["case_id"],
                    original_row_number=r["original_row_number"],
                    timestamp_utc=r["timestamp_utc"],
                    hostname=r["hostname"],
                    username=r["username"],
                    event_id=r["event_id"],
                    raw_record_json=r["raw_record_json"],
                    normalized_fields_json=r["normalized_fields_json"]
                )
                for r in rows
            ]

    def get_evidence_by_id(self, evidence_id: str) -> Optional[EvidenceRecord]:
        with self._get_connection() as conn:
            r = conn.execute("SELECT * FROM evidence_ledger WHERE evidence_id = ?;", (evidence_id,)).fetchone()
            if r:
                return EvidenceRecord(
                    evidence_id=r["evidence_id"],
                    record_sha256=r["record_sha256"],
                    source_file_sha256=r["source_file_sha256"],
                    case_id=r["case_id"],
                    original_row_number=r["original_row_number"],
                    timestamp_utc=r["timestamp_utc"],
                    hostname=r["hostname"],
                    username=r["username"],
                    event_id=r["event_id"],
                    raw_record_json=r["raw_record_json"],
                    normalized_fields_json=r["normalized_fields_json"]
                )
        return None

    # --------------------------------------------------------------------------
    # FINDINGS & RELATIONAL JUNCTION OPERATIONS
    # --------------------------------------------------------------------------
    def insert_finding_with_evidence(self, finding: Finding):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO findings (finding_id, case_id, title, description, severity, mitre_attack, confidence)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """, (finding.finding_id, finding.case_id, finding.title, finding.description, finding.severity, finding.mitre_attack, finding.confidence))

            junction_tuples = [(finding.finding_id, eid) for eid in finding.evidence_ids]
            if junction_tuples:
                cursor.executemany("""
                INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id) VALUES (?, ?);
                """, junction_tuples)

            conn.commit()

    # --------------------------------------------------------------------------
    # REPORT & RELATIONAL JUNCTION OPERATIONS
    # --------------------------------------------------------------------------
    def save_master_report_with_evidence(self, report: MasterReport, cited_evidence_ids: List[str]):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO master_reports (report_id, case_id, markdown_body, report_sha256, verification_status, created_at_utc)
            VALUES (?, ?, ?, ?, ?, ?);
            """, (report.report_id, report.case_id, report.markdown_body, report.report_sha256, report.verification_status, report.created_at_utc))

            if cited_evidence_ids:
                junction_tuples = [(report.report_id, eid) for eid in cited_evidence_ids]
                cursor.executemany("""
                INSERT OR IGNORE INTO report_evidence (report_id, evidence_id) VALUES (?, ?);
                """, junction_tuples)

            conn.commit()

    def record_verification_run(self, run: VerificationRun):
        with self._get_connection() as conn:
            conn.execute("""
            INSERT INTO verification_runs (run_id, report_id, case_id, passed, iteration_count, audit_feedback_json, timestamp_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """, (run.run_id, run.report_id, run.case_id, 1 if run.passed else 0, run.iteration_count, run.audit_feedback_json, run.timestamp_utc))
            conn.commit()
