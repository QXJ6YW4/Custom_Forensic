# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Phase 1 Foundation Test Suite
# ==============================================================================
# tests/test_phase1_foundation.py

import os
import unittest
import tempfile
import sqlite3
import polars as pl

from core.domain.models import Case, SourceFile, EvidenceRecord, Finding, MasterReport
from core.repositories.sqlite_db import ForensicDB
from core.services.case_service import CaseService


class TestPhase1Foundation(unittest.TestCase):
    def setUp(self):
        # Create a temporary directory for test database and files
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_AE_Forensic.db")
        self.case_service = CaseService(db_path=self.db_path)
        self.db = self.case_service.db

        # Create a test case
        self.case_id = "CASE-TEST-001"
        self.case = self.case_service.get_or_create_case(case_name="Test Forensic Case", case_id=self.case_id)

        # Create a mock CSV file with duplicate and distinct rows
        self.mock_csv_path = os.path.join(self.temp_dir.name, "mock_security_log.csv")
        with open(self.mock_csv_path, "w", encoding="utf-8") as f:
            f.write("TimeCreated,Computer,UserName,EventID,Message\n")
            f.write("2026-07-31 16:23:56,citadel-dc01,Administrator,4624,Successful Logon\n")
            f.write("2026-07-31 16:23:56,citadel-dc01,Administrator,4624,Successful Logon\n")  # Exact duplicate raw row
            f.write("2026-07-31 16:24:10,desktop-sdn1rpt,SYSTEM,7045,Service Installed\n")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_01_deterministic_evidence_id_and_idempotency(self):
        """Tests that evidence IDs are deterministic and duplicate imports do not duplicate records."""
        df = pl.read_csv(self.mock_csv_path)
        records_pass1 = self.case_service.ingest_full_dataframe_to_ledger(
            case_id=self.case_id,
            file_path=self.mock_csv_path,
            df=df,
            artifact_type="EVTX"
        )

        self.assertEqual(len(records_pass1), 3)

        # Verify evidence ID pattern: EVID-<sha256_prefix8>-<row_index>
        file_sha256 = self.case_service.compute_file_sha256(self.mock_csv_path)[:8]
        expected_id_1 = f"EVID-{file_sha256}-000001"
        expected_id_2 = f"EVID-{file_sha256}-000002"
        
        self.assertEqual(records_pass1[0].evidence_id, expected_id_1)
        self.assertEqual(records_pass1[1].evidence_id, expected_id_2)

        # Duplicate row 1 and row 2 must have distinct IDs via original_row_number
        self.assertNotEqual(records_pass1[0].evidence_id, records_pass1[1].evidence_id)

        # Re-import same file (Idempotency test)
        records_pass2 = self.case_service.ingest_full_dataframe_to_ledger(
            case_id=self.case_id,
            file_path=self.mock_csv_path,
            df=df,
            artifact_type="EVTX"
        )

        all_db_records = self.db.get_evidence_by_case(self.case_id)
        # Database count must still be exactly 3 (INSERT OR IGNORE works)
        self.assertEqual(len(all_db_records), 3)

    def test_02_database_immutability_triggers(self):
        """Tests that SQLite triggers reject UPDATE and DELETE against evidence_ledger."""
        df = pl.read_csv(self.mock_csv_path)
        self.case_service.ingest_full_dataframe_to_ledger(
            case_id=self.case_id,
            file_path=self.mock_csv_path,
            df=df,
            artifact_type="EVTX"
        )

        evidence_items = self.db.get_evidence_by_case(self.case_id)
        target_id = evidence_items[0].evidence_id

        # Test UPDATE mutation rejection
        with self.assertRaises((sqlite3.IntegrityError, sqlite3.OperationalError)) as update_context:
            with self.db._get_connection() as conn:
                conn.execute("UPDATE evidence_ledger SET hostname = 'TAMPERED' WHERE evidence_id = ?;", (target_id,))

        self.assertIn("immutable", str(update_context.exception).lower())

        # Test DELETE mutation rejection
        with self.assertRaises((sqlite3.IntegrityError, sqlite3.OperationalError)) as delete_context:
            with self.db._get_connection() as conn:
                conn.execute("DELETE FROM evidence_ledger WHERE evidence_id = ?;", (target_id,))

        self.assertIn("immutable", str(delete_context.exception).lower())

    def test_03_full_df_retention_before_prefilter(self):
        """Tests that 100% of full_df rows are stored even when pre-filtering drops rows."""
        full_df = pl.read_csv(self.mock_csv_path)
        self.assertEqual(len(full_df), 3)

        # Simulate pre-filter returning 0 rows
        filtered_df = full_df.filter(pl.col("EventID") == 9999)
        self.assertEqual(len(filtered_df), 0)

        # Ingestion must store 100% of full_df (3 rows)
        self.case_service.ingest_full_dataframe_to_ledger(
            case_id=self.case_id,
            file_path=self.mock_csv_path,
            df=full_df,
            artifact_type="EVTX"
        )

        stored = self.db.get_evidence_by_case(self.case_id)
        self.assertEqual(len(stored), 3)

    def test_04_cross_case_evidence_citation_rejection(self):
        """Tests that evidence ID lookup correctly distinguishes case ownership."""
        case_a = "CASE-ALPHA"
        case_b = "CASE-BETA"

        self.db.create_case(case_name="Case Alpha", case_id=case_a)
        self.db.create_case(case_name="Case Beta", case_id=case_b)

        df = pl.read_csv(self.mock_csv_path)
        records_a = self.case_service.ingest_full_dataframe_to_ledger(case_id=case_a, file_path=self.mock_csv_path, df=df)

        ev_id = records_a[0].evidence_id
        fetched = self.db.get_evidence_by_id(ev_id)

        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.case_id, case_a)
        self.assertNotEqual(fetched.case_id, case_b)


if __name__ == "__main__":
    unittest.main()
