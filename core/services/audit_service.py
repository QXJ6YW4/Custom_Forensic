# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Forensic Audit Export Service Layer
# ==============================================================================
# core/services/audit_service.py

import os
import csv
import json
import zipfile
import hashlib
import datetime
from typing import Dict, List, Any, Optional, Tuple

from core.repositories.sqlite_db import ForensicDB


class AuditExportService:
    """
    Forensic Audit Export Service.
    Generates cryptographically sealed, court-ready investigation bundles (.zip)
    with internal file-level SHA-256 manifests and external standalone bundle checksums.
    """
    def __init__(self, db_path: str = "AE_Forensic.db"):
        self.db = ForensicDB(db_path=db_path)

    @staticmethod
    def _compute_sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _compute_sha256_file(filepath: str) -> str:
        hasher = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    def build_audit_bundle(self, case_id: str, output_dir: str = "exports") -> Dict[str, Any]:
        """
        Builds an immutable forensic audit bundle for the specified case.
        Returns a dictionary containing zip path, external checksum path, and manifest details.
        """
        os.makedirs(output_dir, exist_ok=True)
        now_str = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d_%H%M%S")
        now_utc = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        case = self.db.get_case(case_id)
        if not case:
            raise ValueError(f"Case with ID '{case_id}' not found in database.")

        # Temporary in-memory or staging dict for bundle files
        bundle_files_bytes: Dict[str, bytes] = {}

        # 1. evidence_manifest.json
        source_files = self.db.get_source_files_by_case(case_id)
        manifest_data = {
            "case_id": case.case_id,
            "case_name": case.case_name,
            "investigator": case.investigator,
            "bundle_generated_utc": now_utc,
            "source_files": [sf.to_dict() for sf in source_files],
            "total_source_files": len(source_files)
        }
        bundle_files_bytes["evidence_manifest.json"] = json.dumps(manifest_data, indent=2).encode("utf-8")

        # 2. evidence_ledger.csv
        evidence_records = self.db.get_evidence_by_case(case_id)
        csv_buffer = []
        if evidence_records:
            header = ["evidence_id", "record_sha256", "source_file_sha256", "original_row_number",
                      "timestamp_utc", "hostname", "username", "event_id", "normalized_fields_json", "raw_record_json"]
            csv_lines = [",".join(f'"{h}"' for h in header)]
            for r in evidence_records:
                row = [
                    r.evidence_id,
                    r.record_sha256,
                    r.source_file_sha256,
                    str(r.original_row_number),
                    r.timestamp_utc,
                    r.hostname,
                    r.username,
                    r.event_id or "",
                    r.normalized_fields_json.replace('"', '""'),
                    r.raw_record_json.replace('"', '""')
                ]
                csv_lines.append(",".join(f'"{col}"' for col in row))
            csv_content = "\n".join(csv_lines)
        else:
            csv_content = "evidence_id,record_sha256,source_file_sha256,original_row_number,timestamp_utc,hostname,username,event_id,normalized_fields_json,raw_record_json\n"
        bundle_files_bytes["evidence_ledger.csv"] = csv_content.encode("utf-8")

        # 3. findings_triage.json
        findings = self.db.get_findings_by_case(case_id)
        findings_data = {
            "case_id": case.case_id,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings]
        }
        bundle_files_bytes["findings_triage.json"] = json.dumps(findings_data, indent=2).encode("utf-8")

        # 4. verification_audit.json
        runs = self.db.get_verification_runs_by_case(case_id)
        verification_data = {
            "case_id": case.case_id,
            "total_verification_cycles": len(runs),
            "runs": [r.to_dict() for r in runs]
        }
        bundle_files_bytes["verification_audit.json"] = json.dumps(verification_data, indent=2).encode("utf-8")

        # 5. final_report.md
        latest_report = self.db.get_latest_master_report(case_id)
        report_text = latest_report.markdown_body if latest_report else f"# Master Forensic Report\n*No report generated for case {case_id}.*"
        bundle_files_bytes["final_report.md"] = report_text.encode("utf-8")

        # 6. manifest_sha256.json (Internal File Hash Table)
        internal_hashes = {}
        for filename, data_bytes in bundle_files_bytes.items():
            internal_hashes[filename] = self._compute_sha256_bytes(data_bytes)
        
        internal_manifest = {
            "bundle_version": "2.0",
            "case_id": case.case_id,
            "generated_at_utc": now_utc,
            "file_hashes_sha256": internal_hashes
        }
        bundle_files_bytes["manifest_sha256.json"] = json.dumps(internal_manifest, indent=2).encode("utf-8")

        # Build ZIP archive
        zip_filename = f"Case_{case.case_id}_Audit_Bundle_{now_str}.zip"
        zip_filepath = os.path.abspath(os.path.join(output_dir, zip_filename))

        with zipfile.ZipFile(zip_filepath, "w", zipfile.ZIP_DEFLATED) as zip_out:
            for filename, data_bytes in bundle_files_bytes.items():
                zip_out.writestr(filename, data_bytes)

        # 7. External Standalone Checksum File (.zip.sha256)
        zip_sha256 = self._compute_sha256_file(zip_filepath)
        sha256_filename = f"{zip_filename}.sha256"
        sha256_filepath = os.path.abspath(os.path.join(output_dir, sha256_filename))

        with open(sha256_filepath, "w", encoding="utf-8") as sha_f:
            sha_f.write(f"{zip_sha256}  {zip_filename}\n")

        print(f"[AuditExportService] 📦 Created Sealed Audit Bundle: '{zip_filename}' (SHA256: {zip_sha256[:12]}...)")

        return {
            "case_id": case.case_id,
            "zip_filename": zip_filename,
            "zip_filepath": zip_filepath,
            "sha256_filename": sha256_filename,
            "sha256_filepath": sha256_filepath,
            "zip_sha256": zip_sha256,
            "internal_manifest": internal_manifest,
            "total_files": len(bundle_files_bytes),
            "generated_at_utc": now_utc
        }
