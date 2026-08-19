# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - SQLite Repository Layer with Clean Connection Closing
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
    relational junction tables, WAL concurrency mode, and clean connection disposal.
    """
    def __init__(self, db_path: str = "AE_Forensic.db"):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA cache_size = -64000;")  # 64 MB RAM cache limit
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        """Initializes database schema and immutability triggers."""
        conn = self._get_connection()
        try:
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

            # Compound Indices for Instant Lookups & Timeline Sorting
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_case_host ON evidence_ledger(case_id, hostname);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_case_eid ON evidence_ledger(case_id, event_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_timestamp ON evidence_ledger(timestamp_utc);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence_ledger(case_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_source_files_case ON source_files(case_id);")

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
        finally:
            conn.close()

    # --------------------------------------------------------------------------
    # CASE OPERATIONS
    # --------------------------------------------------------------------------
    def create_case(self, case_name: str, investigator: str = "Lead Forensic Examiner", case_id: Optional[str] = None) -> Case:
        """Creates or retrieves a case."""
        if not case_id:
            now_str = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d_%H%M%S")
            case_id = f"CASE-{now_str}"

        created_at = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        case = Case(case_id=case_id, case_name=case_name, investigator=investigator, created_at_utc=created_at, status="ACTIVE")

        conn = self._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR IGNORE INTO cases (case_id, case_name, investigator, created_at_utc, status)
            VALUES (?, ?, ?, ?, ?);
            """, (case.case_id, case.case_name, case.investigator, case.created_at_utc, case.status))
            conn.commit()
        finally:
            conn.close()

        return case

    def get_case(self, case_id: str) -> Optional[Case]:
        conn = self._get_connection()
        try:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?;", (case_id,)).fetchone()
            if row:
                return Case(
                    case_id=row["case_id"],
                    case_name=row["case_name"],
                    investigator=row["investigator"],
                    created_at_utc=row["created_at_utc"],
                    status=row["status"]
                )
        finally:
            conn.close()
        return None

    # --------------------------------------------------------------------------
    # SOURCE FILE OPERATIONS
    # --------------------------------------------------------------------------
    def insert_source_file(self, source_file: SourceFile):
        conn = self._get_connection()
        try:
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
        finally:
            conn.close()

    # --------------------------------------------------------------------------
    # EVIDENCE LEDGER OPERATIONS (Bulk Idempotent Ingestion)
    # --------------------------------------------------------------------------
    def insert_evidence_batch(self, records: List[EvidenceRecord]):
        """Idempotent bulk insertion of EvidenceRecord items in RAM-safe 500-record batches."""
        if not records:
            return

        chunk_size = 500
        for i in range(0, len(records), chunk_size):
            sub_batch = records[i:i + chunk_size]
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
                for r in sub_batch
            ]

            conn = self._get_connection()
            try:
                conn.executemany("""
                INSERT OR IGNORE INTO evidence_ledger (
                    evidence_id, record_sha256, source_file_sha256, case_id, original_row_number,
                    timestamp_utc, hostname, username, event_id, raw_record_json, normalized_fields_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, batch_tuples)
                conn.commit()
            finally:
                conn.close()

        import gc
        gc.collect()

    def get_evidence_by_case(self, case_id: str) -> List[EvidenceRecord]:
        conn = self._get_connection()
        try:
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
        finally:
            conn.close()

    def get_critical_evidence_by_case(self, case_id: str) -> List[EvidenceRecord]:
        """Queries corroborated critical security event records and high-value threat rows for coverage auditing."""
        conn = self._get_connection()
        try:
            query = """
            SELECT * FROM evidence_ledger 
            WHERE case_id = ? AND (
                event_id IN ('7045', '4672', '4688', '1102', '4697', '4720', '4728', '4732', '104', '4104')
                OR raw_record_json LIKE '%mimikatz%'
                OR raw_record_json LIKE '%vssadmin%'
                OR raw_record_json LIKE '%timestomp%'
                OR raw_record_json LIKE '%Zone.Identifier%'
                OR raw_record_json LIKE '%-encodedcommand%'
                OR raw_record_json LIKE '%-enc %'
                OR raw_record_json LIKE '%downloadstring%'
                OR raw_record_json LIKE '%downloadfile%'
                OR raw_record_json LIKE '%invoke-expression%'
                OR raw_record_json LIKE '%-exec bypass%'
                OR raw_record_json LIKE '%-executionpolicy bypass%'
                OR raw_record_json LIKE '%-w hidden%'
                OR raw_record_json LIKE '%-windowstyle hidden%'
                OR (raw_record_json LIKE '%powershell%' AND (
                    raw_record_json LIKE '%CurrentVersion\\Run%'
                    OR raw_record_json LIKE '%CurrentVersion\\RunOnce%'
                    OR raw_record_json LIKE '%http://%'
                    OR raw_record_json LIKE '%https://%'
                    OR raw_record_json LIKE '%FromBase64String%'
                    OR raw_record_json LIKE '%Net.WebClient%'
                    OR event_id IN ('4688', '7045', '4104')
                ))
                OR (raw_record_json LIKE '%certutil%' AND (raw_record_json LIKE '%urlcache%' OR raw_record_json LIKE '%decode%'))
            )
            ORDER BY original_row_number ASC;
            """
            rows = conn.execute(query, (case_id,)).fetchall()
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
        finally:
            conn.close()

    def get_evidence_by_id(self, evidence_id: str) -> Optional[EvidenceRecord]:
        conn = self._get_connection()
        try:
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
        finally:
            conn.close()
        return None

    def search_evidence(self, query_str: str, case_id: Optional[str] = None, limit: int = 30) -> List[EvidenceRecord]:
        """Searches evidence records by keyword, hostname, username, or event ID."""
        conn = self._get_connection()
        try:
            tokens = [t.strip() for t in query_str.split() if len(t.strip()) > 2]
            if not tokens:
                tokens = [query_str.strip()]
            
            where_clauses = []
            params = []
            
            if case_id:
                where_clauses.append("case_id = ?")
                params.append(case_id)
                
            token_clauses = []
            for t in tokens[:5]:
                token_clauses.append("(raw_record_json LIKE ? OR hostname LIKE ? OR username LIKE ? OR event_id LIKE ?)")
                p = f"%{t}%"
                params.extend([p, p, p, p])
                
            if token_clauses:
                where_clauses.append(f"({' OR '.join(token_clauses)})")
                
            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            sql = f"SELECT * FROM evidence_ledger {where_sql} ORDER BY original_row_number ASC LIMIT ?;"
            params.append(limit)
            
            rows = conn.execute(sql, params).fetchall()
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
        finally:
            conn.close()

    # --------------------------------------------------------------------------
    # FINDINGS & RELATIONAL JUNCTION OPERATIONS
    # --------------------------------------------------------------------------
    def insert_finding_with_evidence(self, finding: Finding):
        conn = self._get_connection()
        try:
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
        finally:
            conn.close()

    # --------------------------------------------------------------------------
    # REPORT & RELATIONAL JUNCTION OPERATIONS
    # --------------------------------------------------------------------------
    def save_master_report_with_evidence(self, report: MasterReport, cited_evidence_ids: List[str]):
        conn = self._get_connection()
        try:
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
        finally:
            conn.close()

    def record_verification_run(self, run: VerificationRun):
        conn = self._get_connection()
        try:
            conn.execute("""
            INSERT INTO verification_runs (run_id, report_id, case_id, passed, iteration_count, audit_feedback_json, timestamp_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """, (run.run_id, run.report_id, run.case_id, 1 if run.passed else 0, run.iteration_count, run.audit_feedback_json, run.timestamp_utc))
            conn.commit()
        finally:
            conn.close()

    def get_verification_runs_by_case(self, case_id: str) -> List[VerificationRun]:
        conn = self._get_connection()
        try:
            rows = conn.execute("SELECT * FROM verification_runs WHERE case_id = ? ORDER BY timestamp_utc DESC;", (case_id,)).fetchall()
            return [
                VerificationRun(
                    run_id=r["run_id"],
                    report_id=r["report_id"],
                    case_id=r["case_id"],
                    passed=bool(r["passed"]),
                    iteration_count=r["iteration_count"],
                    audit_feedback_json=r["audit_feedback_json"],
                    timestamp_utc=r["timestamp_utc"]
                )
                for r in rows
            ]
        finally:
            conn.close()
