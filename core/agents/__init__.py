# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
# core/agents/__init__.py
# Modular Forensic AI Agents Package

from core.agents.ingestion_triage_agent import IngestionTriageAgent
from core.agents.threat_detection_agent import ThreatDetectionAgent, run_threat_detection_agent
from core.agents.evtx_agent import run_evtx_agent
from core.agents.mft_agent import run_mft_agent
from core.agents.lnk_agent import run_lnk_jumplist_agent
from core.agents.execution_agent import run_execution_agent
from core.agents.registry_agent import run_registry_shellbags_agent
from core.agents.synthesis_agent import run_master_synthesis

__all__ = [
    "IngestionTriageAgent",
    "ThreatDetectionAgent",
    "run_threat_detection_agent",
    "run_evtx_agent",
    "run_mft_agent",
    "run_lnk_jumplist_agent",
    "run_execution_agent",
    "run_registry_shellbags_agent",
    "run_master_synthesis",
]
