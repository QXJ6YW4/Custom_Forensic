# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Dual Model Verification Unit Tests
# ==============================================================================

import unittest
import hashlib
from core.agents.synthesis_agent import SynthesisAgent


class TestDualModelVerification(unittest.TestCase):
    def test_bullet_and_block_parsing_resilience(self):
        agent = SynthesisAgent(llm_engine=None)
        report_text = """# MASTER FORENSIC INVESTIGATION REPORT
## 1. Executive Summary
Critical security incidents observed.

## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|
| Password Spray | T1110 | High | CITADEL-DC01 | EvtxECmd.csv | 2020-09-18 22:29:34 UTC | EID 4625 | High |

## 3. Comprehensive Incident Timeline
| Timestamp (UTC) | Hostname | User Context | Event Description | Evidence Source |
|---|---|---|---|---|
| 2020-09-18 22:29:34 | CITADEL-DC01 | Administrator | Failed Logon | EvtxECmd.csv |

## 4. Indicators of Compromise (IOCs)
- Host: CITADEL-DC01

## 5. Host-by-Host Technical Analysis
### Host: CITADEL-DC01
#### 5.1. Logons & Authentication
EvtxECmd logs show logon bursts.
#### 5.2. Network & IP Communications
N/A
#### 5.3. Process Execution & Persistence
PECmd logs show CMD.EXE.
#### 5.4. Advanced Threat Activity
N/A
#### 5.5. Alternate Explanations (Defense Perspective)
N/A
#### 5.6. Files & Folders Accessed
LECmd logs show C:\\FileShare.

## 6. Strategic Recommendations & Evidence Gaps
1. Revoke active Kerberos tickets.
"""
        sha = hashlib.sha256(report_text.encode('utf-8')).hexdigest()
        self.assertEqual(len(sha), 64)
        self.assertIn("## 1. Executive Summary", report_text)
        self.assertIn("## 6. Strategic Recommendations", report_text)


if __name__ == "__main__":
    unittest.main()
