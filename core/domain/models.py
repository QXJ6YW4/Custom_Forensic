# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Domain Models Layer
# ==============================================================================
# core/domain/models.py

import json
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Any, Optional


@dataclass
class Case:
    """Represents a forensic case investigation."""
    case_id: str
    case_name: str
    investigator: str = "Lead Forensic Examiner"
    created_at_utc: str = ""
    status: str = "ACTIVE"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SourceFile:
    """Represents a forensic evidence source file imported into a case."""
    file_sha256: str
    case_id: str
    filename: str
    file_size_bytes: int
    encoding: str = "utf-8"
    delimiter: str = ","
    artifact_type: str = "UNKNOWN"
    ingestion_timestamp_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceRecord:
    """
    Immutable Normalized Evidence Ledger Record.
    Bounded to an exact row of a source CSV file with deterministic cryptographic ID.
    """
    evidence_id: str             # e.g. EVID-61a4d1e3-000142
    record_sha256: str           # sha256(case_id + source_file_sha256 + original_row_number + raw_record_json)
    source_file_sha256: str
    case_id: str
    original_row_number: int     # 1-indexed original CSV line number
    timestamp_utc: str = "N/A"
    hostname: str = "N/A"
    username: str = "N/A"
    event_id: Optional[str] = None
    raw_record_json: str = "{}"
    normalized_fields_json: str = "{}"

    @property
    def raw_record(self) -> Dict[str, Any]:
        try:
            return json.loads(self.raw_record_json)
        except Exception:
            return {}

    @property
    def normalized_fields(self) -> Dict[str, Any]:
        try:
            return json.loads(self.normalized_fields_json)
        except Exception:
            return {}

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["raw_record"] = self.raw_record
        d["normalized_fields"] = self.normalized_fields
        return d


@dataclass
class Finding:
    """Represents an analyst or AI finding linked to one or more EvidenceRecords."""
    finding_id: str
    case_id: str
    title: str
    description: str
    severity: str = "MEDIUM"
    mitre_attack: str = "N/A"
    evidence_ids: List[str] = field(default_factory=list)
    confidence: str = "HIGH"
    review_status: str = "UNREVIEWED"    # UNREVIEWED, APPROVED, REJECTED_FP, DOWNGRADED, REQUIRES_EVIDENCE
    analyst_notes: str = ""
    reviewed_by: str = ""
    reviewed_at_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MasterReport:
    """Represents a generated Master Forensic Report with versioning & stale state tracking."""
    report_id: str
    case_id: str
    markdown_body: str
    report_sha256: str
    verification_status: str = "PENDING"
    created_at_utc: str = ""
    version: int = 1
    parent_report_id: Optional[str] = None
    analyst_edited: bool = False
    is_stale: bool = False
    last_sync_timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationRun:
    """Represents a LangGraph quality audit & verification cycle."""
    run_id: str
    report_id: str
    case_id: str
    passed: bool
    iteration_count: int
    audit_feedback_json: str = "[]"
    timestamp_utc: str = ""

    @property
    def audit_feedback(self) -> List[str]:
        try:
            return json.loads(self.audit_feedback_json)
        except Exception:
            return []

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

