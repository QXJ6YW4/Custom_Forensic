# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Synthesis Engine Unit Tests
# ==============================================================================

import unittest
import os
from core.agents.synthesis_agent import is_valid_hostname, parse_all_specialist_telemetry, SynthesisAgent
from core.utils import extract_evtx_account_roles, clean_username_candidate, extract_best_username, extract_programmatic_usernames


class TestSynthesisEngine(unittest.TestCase):
    def test_hostname_validation(self):
        self.assertTrue(is_valid_hostname("CITADEL-DC01.C137.LOCAL"))
        self.assertTrue(is_valid_hostname("DESKTOP-SDN1RPT"))
        self.assertTrue(is_valid_hostname("WIN-E0PO207ERMD"))
        self.assertFalse(is_valid_hostname("CMD.EXE"))
        self.assertFalse(is_valid_hostname("12345"))

    def test_username_extraction_robustness(self):
        # Test EID 4625 failed logon with PayloadData1
        line_4625 = "UserName: WIN-DC01$ | PayLoadData1: Target: C137\\Administrator | EventID: 4625"
        roles = extract_evtx_account_roles(line_4625, event_id=4625)
        self.assertEqual(roles.get("primary_user"), "Administrator")

        # Test EID 4720 account creation
        line_4720 = "UserName: Admin | PayLoadData1: Subject: C137\\Administrator | EventID: 4720"
        roles_4720 = extract_evtx_account_roles(line_4720, event_id=4720)
        self.assertEqual(roles_4720.get("target_user"), "Admin")
        self.assertEqual(roles_4720.get("creator_user"), "Administrator")

    def test_eid_4672_machine_account_maps_to_system(self):
        # Machine accounts with $ or LocalSystem SID must strictly map to SYSTEM
        line_dc01 = 'UserName: C137\\CITADEL-DC01$ (S-1-5-18) | EventID: 4672 | PayLoadData1: Special privileges assigned'
        roles_dc01 = extract_evtx_account_roles(line_dc01, event_id=4672)
        self.assertEqual(roles_dc01.get("primary_user"), "SYSTEM")
        self.assertEqual(extract_best_username(line_dc01), "SYSTEM")

        line_win = 'UserName: WIN-E0PO207ERMD$ | EventID: 4672'
        roles_win = extract_evtx_account_roles(line_win, event_id=4672)
        self.assertEqual(roles_win.get("primary_user"), "SYSTEM")

        line_sys = 'UserName: NT AUTHORITY\\SYSTEM | EventID: 4672'
        roles_sys = extract_evtx_account_roles(line_sys, event_id=4672)
        self.assertEqual(roles_sys.get("primary_user"), "SYSTEM")

    def test_eid_4672_human_admin_preserved(self):
        # Real human accounts must be preserved
        line_admin = 'UserName: C137\\Administrator | EventID: 4672 | PayLoadData1: Special privileges assigned'
        roles_admin = extract_evtx_account_roles(line_admin, event_id=4672)
        self.assertEqual(roles_admin.get("primary_user"), "Administrator")

        line_rick = 'UserName: C137\\ricksanchez | EventID: 4672'
        roles_rick = extract_evtx_account_roles(line_rick, event_id=4672)
        self.assertEqual(roles_rick.get("primary_user"), "ricksanchez")

    def test_clean_username_candidate_domain_and_fragment_rejection(self):
        # Reject domains and machine names
        self.assertEqual(clean_username_candidate("CITADEL"), "")
        self.assertEqual(clean_username_candidate("C137"), "")
        self.assertEqual(clean_username_candidate("WORKGROUP"), "")
        self.assertEqual(clean_username_candidate("CITADEL-DC01$"), "")

        # Reject truncated fragments and noise
        self.assertEqual(clean_username_candidate("Admi"), "")
        self.assertEqual(clean_username_candidate("WIN-"), "")
        self.assertEqual(clean_username_candidate("DESKTOP-S"), "")
        self.assertEqual(clean_username_candidate("nt"), "")
        self.assertEqual(clean_username_candidate("-"), "")

        # Accept valid users
        self.assertEqual(clean_username_candidate("Administrator"), "Administrator")
        self.assertEqual(clean_username_candidate("Admin"), "Admin")
        self.assertEqual(clean_username_candidate("mortysmith"), "mortysmith")

    def test_database_failed_logon_corroboration(self):
        # When AE_Forensic.db exists, parse_all_specialist_telemetry must extract authoritative counts
        if os.path.exists("AE_Forensic.db"):
            canonical_hosts = ["CITADEL-DC01.C137.local", "WIN-E0PO207ERMD.C137.local", "DESKTOP-SDN1RPT.C137.local"]
            raw_reports = {
                "02_EVTX_Security_Agent_Report.md": """
#### Event 1:
**Timestamp:** 2020-09-18 22:33:15
**Computer/Hostname:** CITADEL-DC01.C137.local
**Event ID & Description:** 4672 - Administrative logon
**Target User / Subject User:** C137\\CITADEL
"""
            }
            tel = parse_all_specialist_telemetry(raw_reports, canonical_hosts, db_path="AE_Forensic.db")
            host_tel = tel["host_telemetry"]

            # Must reflect database ground truth
            self.assertEqual(len(host_tel["CITADEL-DC01.C137.local"]["failed_logons"]), 95)
            self.assertEqual(len(host_tel["WIN-E0PO207ERMD.C137.local"]["failed_logons"]), 1)
            self.assertEqual(len(host_tel["DESKTOP-SDN1RPT.C137.local"]["failed_logons"]), 1)

            # EID 4672 with CITADEL must have mapped to SYSTEM
            logons_dc = host_tel["CITADEL-DC01.C137.local"]["logons"]
            self.assertTrue(len(logons_dc) >= 1)
            self.assertEqual(logons_dc[0]["user"], "SYSTEM")

    def test_infuse_real_telemetry_no_phantom_user(self):
        agent = SynthesisAgent(llm_engine=None)
        canonical_hosts = ["CITADEL-DC01.C137.local"]
        host_tel = {
            "CITADEL-DC01.C137.local": {
                "logons": [{"timestamp": "2020-09-18 22:33:15", "description": "4672 - Administrative logon", "user": "CITADEL", "source": "EvtxECmd_Output.csv"}],
                "failed_logons": [{"timestamp": "2020-09-19 03:21:26", "failure_code": "C000006A", "user": "Administrator"}],
                "account_modifications": [],
                "executions": [],
                "file_accesses": [],
                "network": [],
                "threats": []
            }
        }
        telemetry = {"host_telemetry": host_tel, "timeline_events": []}
        state = {
            "session_id": "TEST_CASE",
            "extracted_hostnames": canonical_hosts,
            "extracted_usernames": ["Administrator"]
        }
        report = agent._infuse_real_telemetry(
            p1="## 1. Executive Summary\nTest summary\n\n## 2. Critical Findings\n| a | b | c | d | e | f | g | h |\n|---|---|---|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |",
            p2="## 3. Comprehensive Incident Timeline\n| a | b | c | d | e |\n|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 |",
            p3="",
            state=state,
            telemetry=telemetry
        )

        # Ensure CITADEL never appears as a user
        self.assertNotIn("User: `CITADEL`", report)
        self.assertNotIn("User: CITADEL", report)
        # 4672 logon must show SYSTEM
        self.assertIn("User: `SYSTEM`", report)
        # Failed logon must show 1x targeting Administrator
        self.assertIn("Recorded 1x authentication failure events targeting user(s) `Administrator`", report)

    def test_programmatic_username_extraction_strict_payload_routing(self):
        # Sample lines covering 4624/4625 (payload target), 4731/4799 (builtin group in payload), 4627 (SIDs in payload), 4720 (created user)
        sample_batch = [
            # EID 4625: target user in PayloadData1
            "EventID: 4625 | UserName: WIN-DC01$ | PayLoadData1: Target: C137\\Administrator (Failure Code: C000006A)",
            # EID 4624: target user in PayloadData1
            "EventID: 4624 | UserName: -\\- | PayLoadData1: TargetUserName: mortysmith | Channel: Security",
            # EID 4731: local group creation (PayloadData1 has group name, NOT a user!)
            "EventID: 4731 | UserName: WIN-DC01$ | PayLoadData1: Target: Builtin\\Remote Desktop Users (S-1-5-32-555)",
            # EID 4799: group enumeration (PayloadData1 has group name)
            "EventID: 4799 | UserName: C137\\Administrator | PayLoadData1: Target: Builtin\\Administrators",
            # EID 4627: group tokens (PayloadData1 has SIDs and INTERACTIVE)
            "EventID: 4627 | UserName: C137\\Administrator | PayLoadData1: S-1-5-18, INTERACTIVE, S-1-5-20",
            # EID 4720: account created (UserName is created user, Payload has creator)
            "EventID: 4720 | UserName: Admin | PayLoadData1: Target: C137\\Admin | Subject: C137\\Administrator",
            # EID 4672: administrative logon (UserName has user or machine account)
            "EventID: 4672 | UserName: C137\\CITADEL-DC01$ (S-1-5-18) | PayLoadData1: Special privileges assigned",
            "EventID: 4672 | UserName: C137\\ricksanchez | PayLoadData1: Special privileges assigned"
        ]

        extracted = extract_programmatic_usernames([{"category": "evtx", "text": "\n".join(sample_batch)}])

        # Must include legitimate users:
        self.assertIn("Administrator", extracted)
        self.assertIn("mortysmith", extracted)
        self.assertIn("Admin", extracted)
        self.assertIn("ricksanchez", extracted)

        # Must NOT include group names, SIDs, machine accounts, or logon tokens:
        self.assertNotIn("Builtin\\Remote Desktop Users", extracted)
        self.assertNotIn("Remote", extracted)
        self.assertNotIn("Builtin\\Administrators", extracted)
        self.assertNotIn("Administrators", extracted)
        self.assertNotIn("S-1-5-18", extracted)
        self.assertNotIn("S-1-5-20", extracted)
        self.assertNotIn("INTERACTIVE", extracted)
        self.assertNotIn("CITADEL-DC01", extracted)
        self.assertNotIn("CITADEL", extracted)
        self.assertNotIn("WIN-DC01", extracted)

    def test_extract_evtx_account_roles_strict_event_id_routing(self):
        # EID 4731: Local group created - Payload has group name, UserName has actor
        line_4731 = "EventID: 4731 | UserName: C137\\Administrator | PayLoadData1: Target: Builtin\\Remote Desktop Users (S-1-5-32-555)"
        roles_4731 = extract_evtx_account_roles(line_4731, event_id=4731)
        self.assertEqual(roles_4731.get("primary_user"), "Administrator")
        self.assertNotEqual(roles_4731.get("primary_user"), "Remote Desktop Users")

        # EID 4799: Local group enumeration - Payload has group name, UserName has actor
        line_4799 = "EventID: 4799 | UserName: C137\\mortysmith | PayLoadData1: Target: Builtin\\Administrators"
        roles_4799 = extract_evtx_account_roles(line_4799, event_id=4799)
        self.assertEqual(roles_4799.get("primary_user"), "mortysmith")
        self.assertNotEqual(roles_4799.get("primary_user"), "Administrators")

        # EID 4627: Group token assignment - Payload has SIDs and INTERACTIVE
        line_4627 = "EventID: 4627 | UserName: C137\\Admin | PayLoadData1: S-1-5-18, INTERACTIVE, S-1-5-20"
        roles_4627 = extract_evtx_account_roles(line_4627, event_id=4627)
        self.assertEqual(roles_4627.get("primary_user"), "Admin")

        # EID 4624: Successful logon - MUST take from PayloadData1
        line_4624 = "EventID: 4624 | UserName: WIN-DC01$ | PayLoadData1: Target: C137\\ricksanchez"
        roles_4624 = extract_evtx_account_roles(line_4624, event_id=4624)
        self.assertEqual(roles_4624.get("primary_user"), "ricksanchez")

        # EID 4625: Failed logon - MUST take from PayloadData1
        line_4625 = "EventID: 4625 | UserName: -\\- | PayLoadData1: TargetUserName: summersmith"
        roles_4625 = extract_evtx_account_roles(line_4625, event_id=4625)
        self.assertEqual(roles_4625.get("primary_user"), "summersmith")

    def test_specialist_parsers_reject_non_timestamped_and_epoch_lines(self):
        from core.agents.evtx_agent import parse_evtx_line_python
        from core.agents.execution_agent import parse_execution_line_python
        from core.agents.mft_agent import parse_mft_line_python
        from core.agents.lnk_agent import parse_lnk_line_python
        from core.agents.registry_agent import parse_registry_line_python

        alert_line = "🚨 HIGH-CONFIDENCE FORENSIC EVENT ALERTS (DFIR_DETECTION_HEURISTICS): Event ID 1102"
        epoch_line = "TimeCreated: 1970-01-01 00:00:00 | Computer: CITADEL-DC01 | EventID: 4624"
        valid_evtx = "TimeCreated: 2020-09-18 22:33:15 | Computer: CITADEL-DC01 | EventID: 4624 | UserName: Administrator"

        # EVTX Parser
        self.assertIsNone(parse_evtx_line_python(alert_line))
        self.assertIsNone(parse_evtx_line_python(epoch_line))
        parsed_evtx = parse_evtx_line_python(valid_evtx)
        self.assertIsNotNone(parsed_evtx)
        self.assertEqual(parsed_evtx["timestamp_str"], "2020-09-18 22:33:15")

        # Execution Parser
        self.assertIsNone(parse_execution_line_python(alert_line))
        self.assertIsNone(parse_execution_line_python("Time: 1970-01-01 00:00:00 | C:\\malware.exe"))
        valid_exec = "Time: 2020-09-18 22:33:15 | Executable: C:\\Windows\\System32\\cmd.exe"
        parsed_exec = parse_execution_line_python(valid_exec)
        self.assertIsNotNone(parsed_exec)
        self.assertEqual(parsed_exec["timestamp_str"], "2020-09-18 22:33:15")

        # MFT Parser
        self.assertIsNone(parse_mft_line_python(alert_line))
        self.assertIsNone(parse_mft_line_python("1970-01-01 00:00:00 C:\\test.txt"))
        valid_mft = "2020-09-18 22:33:15 C:\\Windows\\System32\\calc.exe"
        parsed_mft = parse_mft_line_python(valid_mft)
        self.assertIsNotNone(parsed_mft)
        self.assertEqual(parsed_mft["timestamp_str"], "2020-09-18 22:33:15")

        # LNK Parser
        self.assertIsNone(parse_lnk_line_python(alert_line))
        self.assertIsNone(parse_lnk_line_python("1970-01-01 00:00:00 Target: C:\\test.lnk"))
        valid_lnk = "2020-09-18 22:33:15 TargetIDAbsolutePath: C:\\test.lnk"
        parsed_lnk = parse_lnk_line_python(valid_lnk)
        self.assertIsNotNone(parsed_lnk)
        self.assertEqual(parsed_lnk["timestamp_str"], "2020-09-18 22:33:15")

        # Registry Parser
        self.assertIsNone(parse_registry_line_python(alert_line))
        self.assertIsNone(parse_registry_line_python("1970-01-01 00:00:00 Key: HKLM\\Software"))
        valid_reg = "2020-09-18 22:33:15 KeyPath: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        parsed_reg = parse_registry_line_python(valid_reg)
        self.assertIsNotNone(parsed_reg)
        self.assertEqual(parsed_reg["timestamp_str"], "2020-09-18 22:33:15")

    def test_verifier_node_strict_timestamp_and_host_audit(self):
        agent = SynthesisAgent(llm_engine=None)
        
        valid_report = """# MASTER FORENSIC INVESTIGATION REPORT
## 1. Executive Summary
Summary
## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|
| Finding 1 | T1078 | High | CITADEL-DC01.C137.local | EvtxECmd_Output.csv | 2020-09-18 22:33:15 UTC | User: `Administrator` | High |
## 3. Comprehensive Incident Timeline
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|
| 2020-09-18 22:33:15 | CITADEL-DC01.C137.local | Administrator | Logon | EvtxECmd_Output.csv |
## 4. Indicators of Compromise (IOCs)
- IOCs
## 5. Host-by-Host Technical Analysis
### Host: CITADEL-DC01.C137.local
#### 5.1. Logons & Authentication
- **2020-09-18 22:33:15**: Administrative logon (User: `Administrator`) [Source: `EvtxECmd_Output.csv`]
#### 5.2. Network & IP Communications
None
#### 5.3. Process Execution & Persistence
- **2020-09-18 22:33:15**: Process Executed (PECmd_Output.csv)
#### 5.4. Advanced Threat Activity
None
#### 5.5. Alternate Explanations
None
#### 5.6. Files & Folders Accessed
- **2020-09-18 22:33:15**: Accessed `C:\\test.lnk` (Source: `LECmd_Output.csv`)
## 6. Strategic Recommendations & Evidence Gaps
Recommendations
"""
        state_valid = {
            "master_report": valid_report,
            "extracted_hostnames": ["CITADEL-DC01.C137.local"],
            "enable_verification_loop": True,
            "iteration_count": 0
        }
        res_valid = agent.verifier_node(state_valid)
        self.assertTrue(res_valid["verification_passed"])
        self.assertEqual(len(res_valid["audit_feedback"]), 0)

        # Defect 1: 1970-01-01 timestamp in report
        bad_report_ts = valid_report.replace("2020-09-18 22:33:15", "1970-01-01 00:00:00")
        state_bad_ts = {
            "master_report": bad_report_ts,
            "extracted_hostnames": ["CITADEL-DC01.C137.local"],
            "enable_verification_loop": True,
            "iteration_count": 0
        }
        res_bad_ts = agent.verifier_node(state_bad_ts)
        self.assertFalse(res_bad_ts["verification_passed"])
        self.assertTrue(any("Timestamp Integrity Violation" in fb for fb in res_bad_ts["audit_feedback"]))

        # Defect 2: Unknown_Host in report
        bad_report_host = valid_report.replace("CITADEL-DC01.C137.local", "Unknown_Host")
        state_bad_host = {
            "master_report": bad_report_host,
            "extracted_hostnames": ["CITADEL-DC01.C137.local"],
            "enable_verification_loop": True,
            "iteration_count": 0
        }
        res_bad_host = agent.verifier_node(state_bad_host)
        self.assertFalse(res_bad_host["verification_passed"])
        self.assertTrue(any("Hostname Integrity Violation" in fb for fb in res_bad_host["audit_feedback"]))

    def test_revision_node_scrubs_defects(self):
        agent = SynthesisAgent(llm_engine=None)
        defective_report = """## 2. Critical Findings
| Finding 1 | T1078 | High | CITADEL-DC01.C137.local | EvtxECmd_Output.csv | 1970-01-01 00:00:00 UTC | User: `Administrator` | High |
| Finding 2 | T1078 | High | Unknown_Host | EvtxECmd_Output.csv | 2020-09-18 22:33:15 UTC | User: `Administrator` | High |
| Finding 3 | T1078 | High | CITADEL-DC01.C137.local | EvtxECmd_Output.csv | 2020-09-18 22:33:15 UTC | User: `Administrator` | High |
🚨 HIGH-CONFIDENCE FORENSIC EVENT ALERTS (DFIR_DETECTION_HEURISTICS):
"""
        state = {
            "master_report": defective_report,
            "iteration_count": 0
        }
        revised = agent.revision_node(state)
        cleaned_report = revised["master_report"]

        self.assertNotIn("1970-01-01 00:00:00", cleaned_report)
        self.assertNotIn("Unknown_Host", cleaned_report)
        self.assertNotIn("DFIR_DETECTION_HEURISTICS", cleaned_report)
        self.assertIn("Finding 3", cleaned_report)


if __name__ == "__main__":
    unittest.main()
