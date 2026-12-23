# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Synthesis Engine Unit Tests
# ==============================================================================

import unittest
import os
from core.agents.synthesis_agent import is_valid_hostname, parse_all_specialist_telemetry, SynthesisAgent, lint_audit_report
from core.utils import (
    extract_evtx_account_roles, 
    clean_username_candidate, 
    extract_best_username, 
    extract_programmatic_usernames,
    is_ad_or_channel_object
)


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
        # When AE_Forensic.db exists and is populated, parse_all_specialist_telemetry must extract authoritative counts
        if os.path.exists("AE_Forensic.db") and os.path.getsize("AE_Forensic.db") > 0:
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
        csv_p = "reports/Forensic_Timeline_TEST_CASE.csv"
        if os.path.exists(csv_p):
            os.remove(csv_p)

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
## 7. Investigative Conclusion & Attack Reconstruction
### 7.1. Incident Conclusion: What Happened
Digital forensics investigation confirms intrusion.
### 7.2. Attack Vector & Technical Mechanics: How It Happened
Phase 1 initial access and phase 2 persistence.
### 7.3. Evidentiary Synthesis & Investigative Verdict
Intrusion confirmed with high certainty.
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

    def test_infuse_real_telemetry_generates_section_7(self):
        """Verify that Section 7 is generated with What Happened and How It Happened descriptive subsections."""
        agent = SynthesisAgent(llm_engine=None)
        state = {
            "session_id": "test_sec7",
            "extracted_hostnames": ["CITADEL-DC01.C137.local"],
            "raw_agent_reports": {}
        }
        telemetry = {
            "timeline_events": [
                {
                    "timestamp": "2020-09-18 20:10:00",
                    "hostname": "CITADEL-DC01.C137.local",
                    "user": "Administrator",
                    "description": "4625 - Failed Logon (Code C000006A)",
                    "source": "EvtxECmd_Output.csv"
                },
                {
                    "timestamp": "2020-09-18 21:00:00",
                    "hostname": "CITADEL-DC01.C137.local",
                    "user": "Administrator",
                    "description": "4720 - User Account Created: rogue_admin",
                    "source": "EvtxECmd_Output.csv"
                },
                {
                    "timestamp": "2020-09-19 09:00:00",
                    "hostname": "CITADEL-DC01.C137.local",
                    "user": "Administrator",
                    "description": "1102 - The audit log was cleared",
                    "source": "EvtxECmd_Output.csv"
                }
            ],
            "host_telemetry": {
                "CITADEL-DC01.C137.local": {
                    "logons": [],
                    "failed_logons": [{"timestamp": "2020-09-18 20:10:00", "user": "Administrator", "failure_code": "C000006A"}],
                    "account_modifications": [{"timestamp": "2020-09-18 21:00:00", "user": "Administrator", "description": "4720 - User Account Created"}],
                    "executions": [{"timestamp": "2020-09-18 21:15:00", "description": "cmd.exe executed", "executable": "CMD.EXE"}],
                    "file_accesses": [{"timestamp": "2020-09-18 22:00:00", "target_path": "C:\\Users\\mortysmith\\Desktop\\secret.txt", "user": "mortysmith", "source": "LECmd_Output.csv"}],
                    "network": [],
                    "threats": []
                }
            }
        }
        report = agent._infuse_real_telemetry(
            p1="## 1. Executive Summary\nSummary\n## 2. Critical Findings\n| Col | Col |\n|---|---|",
            p2="## 3. Comprehensive Incident Timeline\nPlaceholder",
            p3="## 4. Indicators of Compromise (IOCs)\nIOCs",
            state=state,
            telemetry=telemetry
        )

        self.assertIn("## 7. Investigative Conclusion & Attack Reconstruction", report)
        self.assertIn("### 7.1. Incident Conclusion: What Happened", report)
        self.assertIn("### 7.2. Attack Vector & Technical Mechanics: How It Happened", report)
        self.assertIn("Phase 1: Initial Access & Authentication Attacks", report)
        self.assertIn("Phase 2: Privilege Escalation & Persistence", report)
        self.assertIn("Phase 3: Workstation Traversal", report)
        self.assertIn("Phase 4: Process Execution", report)
        self.assertIn("Phase 5: Defense Evasion & Anti-Forensic Tampering", report)
        self.assertIn("### 7.3. Evidentiary Synthesis & Investigative Verdict", report)

        csv_path = "reports/Forensic_Timeline_test_sec7.csv"
        if os.path.exists(csv_path):
            os.remove(csv_path)

    def test_lint_audit_report_catches_unfilled_tokens(self):
        """Verify that lint_audit_report catches prompt placeholders like [insert date], [Hostname], etc."""
        # Bad report with unfilled prompt placeholders
        bad_report = """
# MASTER FORENSIC INVESTIGATION REPORT
## 1. Executive Summary
The incident occurred on [insert date] and lasted for [insert timeframe].
Target system: [Hostname].
[TODO: fill in additional details]
"""
        issues = lint_audit_report(bad_report)
        self.assertTrue(len(issues) >= 2)
        issues_str = " ".join(issues)
        self.assertIn("[insert date]", issues_str)
        self.assertIn("[Hostname]", issues_str)

        # Clean report without placeholders
        clean_report = """
# MASTER FORENSIC INVESTIGATION REPORT
## 1. Executive Summary
The incident occurred on 2020-09-18 across target systems: CITADEL-DC01.
"""
        self.assertEqual(len(lint_audit_report(clean_report)), 0)

    def test_entity_whitelisting_rejects_ad_groups_and_channels(self):
        """Verify that Active Directory groups and Event Log channels are identified and rejected as usernames."""
        ad_entities = [
            "Print Operators", "Builtin\\Users", "Remote Desktop Users", 
            "Hyper-V Administrators", "Backup Operators", "Domain Admins",
            "Application", "Security", "System", "Setup",
            "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational"
        ]
        for ent in ad_entities:
            self.assertTrue(is_ad_or_channel_object(ent), f"Failed to identify '{ent}' as AD/channel object")
            self.assertEqual(clean_username_candidate(ent), "", f"clean_username_candidate failed to reject '{ent}'")

        # Human users must pass cleanly
        valid_users = ["Administrator", "Admin", "mortysmith", "jdoe", "analyst1"]
        for u in valid_users:
            self.assertFalse(is_ad_or_channel_object(u), f"False positive: '{u}' misidentified as AD/channel object")
            self.assertEqual(clean_username_candidate(u), u, f"clean_username_candidate failed to accept '{u}'")

    def test_hostname_validation_rejects_ad_groups_and_channels(self):
        """Verify that is_valid_hostname rejects AD groups and Windows Event Log channels."""
        self.assertFalse(is_valid_hostname("Print Operators"))
        self.assertFalse(is_valid_hostname("Builtin\\Users"))
        self.assertFalse(is_valid_hostname("Application"))
        self.assertFalse(is_valid_hostname("Security"))
        self.assertFalse(is_valid_hostname("System"))
        self.assertTrue(is_valid_hostname("CITADEL-DC01.C137.local"))
        self.assertTrue(is_valid_hostname("WIN-E0PO207ERMD"))

    def test_verifier_node_regex_gate_and_entity_attribution(self):
        """Verify that verifier_node catches unfilled prompt tokens and AD entity attributions."""
        agent = SynthesisAgent(llm_engine=None)
        
        # 1. Report with unfilled placeholder token
        report_with_placeholder = """
# MASTER FORENSIC INVESTIGATION REPORT
## 1. Executive Summary
Incident occurred on [insert date].
## 2. Critical Findings
| Finding | MITRE ATT&CK | Severity | Hostname | Source File | Exact Timestamp | Evidence/IOC | Confidence |
|---|---|---|---|---|---|---|---|
| Finding 1 | T1110 | High | CITADEL-DC01 | EvtxECmd_Output.csv | 2020-09-18 20:00:00 | Test | High |
## 3. Comprehensive Incident Timeline
| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |
|---|---|---|---|---|
| 2020-09-18 20:00:00 | CITADEL-DC01 | Admin | Test | EvtxECmd_Output.csv |
## 4. Indicators of Compromise (IOCs)
- **Identified User Accounts:** `Administrator`
## 5. Host-by-Host Technical Analysis
### Host: CITADEL-DC01
#### 5.1. Logons & Authentication
EvtxECmd logons
#### 5.2. Network & IP Communications
None
#### 5.3. Process Execution & Persistence
PECmd exec
#### 5.4. Advanced Threat Activity
None
#### 5.5. Alternate Explanations
None
#### 5.6. Files & Folders Accessed
LECmd files
## 6. Strategic Recommendations & Evidence Gaps
None
## 7. Investigative Conclusion & Attack Reconstruction
Conclusion
"""
        state_placeholder = {
            "session_id": "test_regex_gate",
            "master_report": report_with_placeholder,
            "extracted_hostnames": ["CITADEL-DC01"],
            "enable_verification_loop": True,
            "iteration_count": 0
        }
        res_placeholder = agent.verifier_node(state_placeholder)
        self.assertFalse(res_placeholder["verification_passed"])
        placeholder_feedback = [f for f in res_placeholder["audit_feedback"] if "Prompt Placeholder Violation" in f]
        self.assertTrue(len(placeholder_feedback) > 0)
        self.assertIn("[insert date]", placeholder_feedback[0])

        # 2. Report with AD group falsely listed in Section 4
        report_with_ad_entity = report_with_placeholder.replace("[insert date]", "2020-09-18 20:00:00").replace(
            "`Administrator`", "`Print Operators`, `Administrator`"
        )
        state_ad = {
            "session_id": "test_ad_gate",
            "master_report": report_with_ad_entity,
            "extracted_hostnames": ["CITADEL-DC01"],
            "enable_verification_loop": True,
            "iteration_count": 0
        }
        res_ad = agent.verifier_node(state_ad)
        self.assertFalse(res_ad["verification_passed"])
        entity_feedback = [f for f in res_ad["audit_feedback"] if "Entity Attribution Violation" in f]
        self.assertTrue(len(entity_feedback) > 0)
        self.assertIn("Print Operators", entity_feedback[0])

    def test_validated_model_defaults_and_temperature_lock(self):
        """Verify that default models match the validated stakeholder lineup and enforce temperature 0.0."""
        from core.llm_engine import refresh_ollama_connection
        conn = refresh_ollama_connection()
        self.assertEqual(conn["status"], "connected")
        
        # Verify default model names
        self.assertEqual(conn["llm"].model, "qwen3.5:9b-mlx")
        self.assertEqual(conn["map_llm"].model, "qwen2.5-coder:3b")
        self.assertEqual(conn["verifier_llm"].model, "CyberCrew/notmythos-8b:latest")
        self.assertEqual(conn["embeddings"].model, "bge-m3:latest")

        # Verify hard temperature lock (0.0)
        self.assertEqual(conn["llm"].temperature, 0.0)
        self.assertEqual(conn["map_llm"].temperature, 0.0)
        self.assertEqual(conn["verifier_llm"].temperature, 0.0)

    def test_playbook_driven_heuristics_and_channel_disambiguation(self):
        """Verify Knowledge.yaml heuristics load dynamically and RDPClient EID 1102 / TimeZone EID 104 are never misclassified as log clearing."""
        from core.rule_indexer import get_playbook_heuristics_config
        from core.llm_engine import parse_event_log_entry
        from core.agents.evtx_agent import pre_filter_evtx_events

        cfg = get_playbook_heuristics_config()
        self.assertTrue(len(cfg["baseline_service_prefixes"]) >= 5)
        self.assertTrue(len(cfg["forensic_responder_tools"]) >= 2)

        # RDPClient EID 1102 must resolve to TerminalServices channel, NOT Security log clearing
        rdp_1102 = (
            "Time: 2020-09-19 03:36:23 | Computer: CITADEL-DC01.C137.local | EventId: 1102 | "
            "Channel: Microsoft-Windows-TerminalServices-RDPClient/Operational | "
            "MapDescription: RDP client has initiated a multi-transport connection to the server | "
            "PayloadData1: Address: 10.42.85.115"
        )
        parsed_entry = parse_event_log_entry(rdp_1102)
        self.assertEqual(parsed_entry["channel"], "TerminalServices")

        evtx_filtered = pre_filter_evtx_events(rdp_1102)
        self.assertIn("Outbound RDP Multi-Transport Lateral Movement", evtx_filtered)
        self.assertNotIn("Security Log Cleared", evtx_filtered)

        # Security EID 1102 MUST still be flagged as Security Log Cleared
        sec_1102 = (
            "Time: 2020-09-19 04:00:00 | Computer: CITADEL-DC01.C137.local | EventId: 1102 | "
            "Channel: Security | MapDescription: The audit log was cleared"
        )
        sec_filtered = pre_filter_evtx_events(sec_1102)
        self.assertIn("Security Log Cleared", sec_filtered)

    def test_flexible_subagent_parsers_and_case_date_leak_guard(self):
        """Verify PECmd UTC/Computer format, MFT ParentPath+FileName+SI<FN, LNK LocalPath+CommonPath+Arguments, and Section 1 date-leak guard."""
        from core.agents.mft_agent import parse_mft_line_python, pre_filter_mft_events
        from core.agents.lnk_agent import parse_lnk_line_python
        from core.agents.execution_agent import parse_execution_line_python

        # 1. MFT space-safe ParentPath + FileName + SI<FN timestomp
        mft_line = "Time: 2020-09-18 23:35:35 | Source_CSV_File: host_mft.csv | ParentPath: .\\FileShare\\Secret | FileName: Szechuan Sauce.txt | SI<FN: True | uSecZeros: True"
        pm = parse_mft_line_python(mft_line)
        self.assertIsNotNone(pm)
        self.assertEqual(pm["file_path"], "C:\\FileShare\\Secret\\Szechuan Sauce.txt")
        mft_filt = pre_filter_mft_events(mft_line)
        self.assertIn("Timestomping Detected", mft_filt)

        # 2. LNK LocalPath + CommonPath + Arguments
        lnk_line = 'Time: 2020-09-19 03:36:25 | Source_CSV_File: host_auto.csv | LocalPath: C:\\Windows\\System32\\mstsc.exe | Arguments: /v:"desktop-sdn1rpt"'
        plnk = parse_lnk_line_python(lnk_line)
        self.assertIsNotNone(plnk)
        self.assertIn('C:\\Windows\\System32\\mstsc.exe /v:"desktop-sdn1rpt"', plnk["target_path"])

        # 3. Execution space-safe filename (e.g. FTK IMAGER.EXE)
        ex_line = "Time: 2020-09-19 05:09:56 | Source_CSV_File: host_pecmd.csv | ExecutableName: FTK IMAGER.EXE"
        pex = parse_execution_line_python(ex_line)
        self.assertIsNotNone(pex)
        self.assertEqual(pex["exe_path"], "FTK IMAGER.EXE")

        # 4. Section 1 Case-Creation Date Hallucination Guard & Verifier negative-defect guard
        class MockCleanVerifier:
            def invoke(self, prompt):
                return "Defects:\n- The report does not contain any defects. All sections verified."

        agent = SynthesisAgent(llm_engine=None, verifier_llm=MockCleanVerifier(), verifier_model_name="notmythos-mock")
        telemetry = {
            "timeline_events": [
                {"timestamp": "2020-09-19 03:21:26", "hostname": "HOST-A", "user": "Administrator", "description": "4625 - Failed Logon", "source": "EvtxECmd_Output.csv"}
            ],
            "host_telemetry": {
                "HOST-A": {
                    "logons": [], "failed_logons": [{"timestamp": "2020-09-19 03:21:26", "user": "Administrator", "failure_code": "C000006A"}],
                    "account_modifications": [], "executions": [], "file_accesses": [], "network": [], "threats": [], "registry_persistence": []
                }
            },
            "confirmed_breaches": [],
            "pre_rename_hosts": {},
            "timezone_notes": [],
            "observed_ips": {}
        }
        state = {"session_id": "CASE-20261222_UNITTEST", "extracted_hostnames": ["HOST-A"]}
        leaked_p1 = (
            "# MASTER FORENSIC INVESTIGATION REPORT\n\n## 1. Executive Summary\n"
            "**Case Reference:** CASE-20261222_UNITTEST\n\n"
            "**WHEN:** The confirmed incident timeframe is anchored to **2026-12-22** at 15:02:01 UTC across multiple systems with sustained dwell activity.\n\n"
            "## 2. Critical Findings\n| a | b |\n|---|---|\n"
        )
        infused = agent._infuse_real_telemetry(leaked_p1, "", "", state, telemetry)
        self.assertNotIn("2026-12-22", infused.split("## 2. Critical Findings")[0])
        self.assertIn("2020-09-19 03:21:26 UTC", infused.split("## 2. Critical Findings")[0])
        # Must NOT claim EID 1102 audit log clearing when none occurred
        self.assertNotIn("captures **Security Event ID 1102**", infused)

        # Verifier must pass cleanly even when mock verifier says 'does not contain any defects'
        v_res = agent.verifier_node({
            "session_id": "CASE-20261222_UNITTEST",
            "master_report": infused,
            "extracted_hostnames": ["HOST-A"],
            "enable_verification_loop": True,
            "iteration_count": 0
        })
        self.assertTrue(v_res["verification_passed"], f"Unexpected feedback: {v_res['audit_feedback']}")

        csv_p = "reports/Forensic_Timeline_CASE-20261222_UNITTEST.csv"
        if os.path.exists(csv_p):
            os.remove(csv_p)

    def test_multi_artifact_sqlite_corroboration_on_reference_db(self):
        """When AE_Forensic.db is present, verify generic multi-signal host correlation and multi-artifact extraction."""
        if not (os.path.exists("AE_Forensic.db") and os.path.getsize("AE_Forensic.db") > 0):
            self.skipTest("AE_Forensic.db not present")

        canonical_hosts = [
            "CITADEL-DC01.C137.local",
            "DESKTOP-SDN1RPT.C137.local",
            "WIN-2IH1TBB9I4Q",
            "WIN-E0PO207ERMD.C137.local",
            "WIN-HRJHA99CCDO"
        ]
        tel = parse_all_specialist_telemetry({}, canonical_hosts, db_path="AE_Forensic.db", case_id="CASE-20261222_150201")

        # 1. Brute-force breach confirmed on DC with attacker IP 194.61.24.102
        breaches = tel["confirmed_breaches"]
        self.assertTrue(len(breaches) >= 1)
        self.assertEqual(breaches[0]["hostname"], "CITADEL-DC01.C137.local")
        self.assertEqual(breaches[0]["user"], "Administrator")
        self.assertIn("194.61.24.102", breaches[0]["attacker_endpoint"])

        # 2. Pre-rename WIN-* hosts generically detected
        self.assertIn("WIN-E0PO207ERMD.C137.local", tel["pre_rename_hosts"])
        self.assertIn("WIN-2IH1TBB9I4Q", tel["pre_rename_hosts"])

        # 3. LNK/JumpLists & MFT Timestomping & Registry Run persistence recovered on DC and Desktop
        dc_files = " ".join(f["target_path"] for f in tel["host_telemetry"]["CITADEL-DC01.C137.local"]["file_accesses"])
        self.assertIn("Szechuan Sauce.txt", dc_files)
        self.assertIn("Beth_Secret.txt", dc_files)
        self.assertTrue(any(t.get("is_timestomped") for t in tel["host_telemetry"]["CITADEL-DC01.C137.local"]["threats"]))
        self.assertTrue(len(tel["host_telemetry"]["CITADEL-DC01.C137.local"]["registry_persistence"]) >= 1)

        desk_files = " ".join(f["target_path"] for f in tel["host_telemetry"]["DESKTOP-SDN1RPT.C137.local"]["file_accesses"])
        self.assertIn("loot.lnk", desk_files)

    def test_unseen_non_case001_dataset_generalizability(self):
        """End-to-end generalizability test on a synthetic unseen 2025 webshell/service/Security-1102 dataset
        (zero RDP brute-force, zero timestomping, hostless KAPE CSVs) plus an EVTX-only verifier boundary test.
        """
        import json
        import sqlite3
        import tempfile
        from core.repositories.sqlite_db import ForensicDB

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "unseen_case.db")
            ForensicDB(db_path=db_path)

            conn = sqlite3.connect(db_path)
            c = conn.cursor()
            cid = "CASE-20261223_UNSEEN01"
            c.execute(
                "INSERT INTO cases (case_id, case_name, investigator, created_at_utc, status) VALUES (?, ?, ?, ?, ?)",
                (cid, "Synthetic Webshell Case", "Analyst", "2026-12-23 00:00:00", "OPEN")
            )

            files_meta = [
                ("sha_evtx", "20250411140000_EvtxECmd_Output.csv", "evtx"),
                ("sha_pecmd", "20250411140020_PECmd_Output.csv", "prefetch"),
                ("sha_lnk", "20250411140035_LECmd_Output.csv", "lnk"),
                ("sha_mft", "20250411140040_MFTECmd_$MFT_Output.csv", "mft"),
                ("sha_reg", "20250411140045_RECmd_Output.csv", "registry_recmd"),
            ]
            for fsha, fname, atype in files_meta:
                c.execute(
                    "INSERT INTO source_files (file_sha256, case_id, filename, file_size_bytes, encoding, delimiter, artifact_type, ingestion_timestamp_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (fsha, cid, fname, 1024, "utf-8", ",", atype, "2026-12-23 00:00:00")
                )

            rows = [
                # Benign Intel(R) driver with parentheses — MUST NOT be flagged or truncated
                ("EVID-u0000001-000001", "rsha1", "sha_evtx", cid, 1, "2025-04-11 10:00:00", "CORP-WEB01.acme.corp", "SYSTEM", "7045", json.dumps({
                    "Channel": "System", "Computer": "CORP-WEB01.acme.corp", "EventId": 7045,
                    "MapDescription": "A service was installed in the system",
                    "PayloadData1": "Name: Intel(R) PRO/1000 MT Network Connection",
                    "ExecutableInfo": "\\SystemRoot\\System32\\drivers\\e1i65x64.sys"
                })),
                # Malicious custom service with XML &gt; entity — MUST unescape & populate dynamic suspicious_service_binaries
                ("EVID-u0000001-000002", "rsha2", "sha_evtx", cid, 2, "2025-04-11 10:05:00", "CORP-WEB01.acme.corp", "SYSTEM", "7045", json.dumps({
                    "Channel": "System", "Computer": "CORP-WEB01.acme.corp", "EventId": 7045,
                    "MapDescription": "A service was installed in the system",
                    "PayloadData1": "Name: evilsvc",
                    "ExecutableInfo": "cmd.exe /c C:\\ProgramData\\beacon_x64.exe &gt; \\\\.\\pipe\\evilpipe"
                })),
                # Authentic Security EID 1102 audit log cleared
                ("EVID-u0000001-000003", "rsha3", "sha_evtx", cid, 3, "2025-04-11 10:20:00", "CORP-WEB01.acme.corp", "webadmin", "1102", json.dumps({
                    "Channel": "Security", "Computer": "CORP-WEB01.acme.corp", "EventId": 1102,
                    "MapDescription": "The audit log was cleared",
                    "UserName": "ACME\\webadmin"
                })),
                # Hostless PECmd: benign VC_redist in Temp & MOBSYNC.EXE (MUST NOT be flagged as nc.exe!)
                ("EVID-u0000002-000001", "rsha4", "sha_pecmd", cid, 1, "2025-04-11 10:02:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastRun": "2025-04-11 10:02:00", "ExecutableName": "C:\\Windows\\Temp\\VC_redist.x64.exe"
                })),
                ("EVID-u0000002-000003", "rsha4b", "sha_pecmd", cid, 3, "2025-04-11 10:03:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastRun": "2025-04-11 10:03:00", "ExecutableName": "C:\\Windows\\System32\\MOBSYNC.EXE"
                })),
                # Hostless PECmd: beacon_x64.exe (MUST be dynamically elevated from EID 7045!)
                ("EVID-u0000002-000002", "rsha5", "sha_pecmd", cid, 2, "2025-04-11 10:06:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastRun": "2025-04-11 10:06:00", "ExecutableName": "C:\\ProgramData\\beacon_x64.exe"
                })),
                # Hostless LECmd: non-default root C:\Finance\Q1_Payroll.xlsx with older TargetCreated vs real LastModified
                ("EVID-u0000003-000001", "rsha6", "sha_lnk", cid, 1, "2025-04-11 10:15:00", "Unknown_Host", "webadmin", "", json.dumps({
                    "LastModified": "2025-04-11 10:15:00", "TargetCreated": "2022-01-01 00:00:00",
                    "LocalPath": "C:\\Finance\\Q1_Payroll.xlsx"
                })),
                # Hostless MFT: benign ServerList.xml with SI<FN=True, uSecZeros=False (MUST NOT trigger timestomping FP!)
                ("EVID-u0000004-000001", "rsha7", "sha_mft", cid, 1, "2025-04-11 10:10:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "FileName": "ServerList.xml",
                    "ParentPath": ".\\Users\\webadmin\\AppData\\Roaming\\Microsoft\\Windows\\ServerManager",
                    "IsDirectory": False, "SI<FN": True, "uSecZeros": False,
                    "Created0x10": "2025-04-11 10:10:00", "LastRecordChange0x10": "2025-04-11 10:10:00"
                })),
                # Hostless Registry Run + OS Version (ProductName / CurrentBuild) with CsiTool-CreateHive prefix
                ("EVID-u0000005-000001", "rsha8", "sha_reg", cid, 1, "2025-04-11 10:07:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastWriteTimestamp": "2025-04-11 10:07:00",
                    "KeyPath": "CsiTool-CreateHive-{1234-5678}\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "ValueName": "WebSync", "ValueData": "C:\\ProgramData\\beacon_x64.exe",
                    "Description": "Run Key"
                })),
                ("EVID-u0000005-000002", "rsha9", "sha_reg", cid, 2, "2025-04-11 10:00:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastWriteTimestamp": "2025-04-11 10:00:00",
                    "KeyPath": "CsiTool-CreateHive-{1234-5678}\\Microsoft\\Windows NT\\CurrentVersion",
                    "ValueName": "ProductName", "ValueData": "Windows Server 2022 Standard",
                    "Description": "System Info"
                })),
                ("EVID-u0000005-000003", "rsha10", "sha_reg", cid, 3, "2025-04-11 10:00:00", "Unknown_Host", "SYSTEM", "", json.dumps({
                    "LastWriteTimestamp": "2025-04-11 10:00:00",
                    "KeyPath": "CsiTool-CreateHive-{1234-5678}\\Microsoft\\Windows NT\\CurrentVersion",
                    "ValueName": "CurrentBuild", "ValueData": "20348",
                    "Description": "System Info"
                })),
            ]
            for r in rows:
                c.execute(
                    "INSERT INTO evidence_ledger (evidence_id, record_sha256, source_file_sha256, case_id, original_row_number, timestamp_utc, hostname, username, event_id, raw_record_json, normalized_fields_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}')",
                    r
                )
            conn.commit()
            conn.close()

            canonical_hosts = ["CORP-WEB01.acme.corp"]
            # Also inject a phantom out-of-range LLM sub-agent event + bare @shell32.dll + WORK user fragment
            phantom_raw = {
                "02_EVTX_Security_Agent_Report.md": (
                    "#### Event 1:\n**Timestamp:** 2025-04-01 00:00:00\n**Computer:** CORP-WEB01.acme.corp\n"
                    "**Event ID & Description:** Security Event\n**Target User / Subject User:** WORK\n"
                ),
                "05_LNK_JumpLists_Agent_Report.md": (
                    "#### 2025-04-11 10:12:00\n**Computer:** CORP-WEB01.acme.corp\n**User:** SYSTEM\n"
                    "**TargetIDAbsolutePath:** C:\\@shell32.dll\n**Source CSV File:** 20250411140035_LECmd_Output.csv\n"
                ),
            }
            tel = parse_all_specialist_telemetry(phantom_raw, canonical_hosts, db_path=db_path, case_id=cid)

            agent = SynthesisAgent(llm_engine=None, db_path=db_path)
            report = agent._infuse_real_telemetry(
                p1="", p2="", p3="",
                state={"session_id": cid, "extracted_hostnames": canonical_hosts},
                telemetry=tel
            )

            # Positive checks: unseen dataset evidence & OS version cleanly recovered & attributed
            self.assertIn("evilsvc", report)
            self.assertIn("beacon_x64.exe", report)
            self.assertIn("cmd.exe /c C:\\ProgramData\\beacon_x64.exe > \\\\.\\pipe\\evilpipe", report)
            self.assertIn("Q1_Payroll.xlsx", report)
            self.assertIn("Security Event ID 1102", report)
            self.assertIn("Microsoft\\Windows\\CurrentVersion\\Run [WebSync]", report)
            self.assertIn("Windows Server 2022 Standard (Build 20348)", report)

            # Negative checks: zero FPs, zero HTML leaks, zero phantom dates, zero WORK/shell32/MOBSYNC FPs
            self.assertEqual(clean_username_candidate("WORK"), "")
            self.assertNotIn("2025-04-01", report)
            self.assertNotIn("@shell32.dll", report.lower())
            self.assertNotIn("&gt;", report)
            self.assertNotIn("Service: Intel(R", report)
            self.assertNotIn("CsiTool-CreateHive", report)
            self.assertNotIn("ServerList.xml", report)
            self.assertNotIn("spanning Telemetry spanning", report)
            self.assertNotIn("automated brute-force authentication attack", report)
            self.assertNotIn("external brute-force authentication compromise", report)
            # VC_redist, MOBSYNC, and Intel(R) driver must NOT be flagged Critical in Section 2 or Malicious IOCs in Section 4
            sec2 = report.split("## 2. Critical Findings", 1)[1].split("## 3.", 1)[0]
            sec4 = report.split("## 4. Indicators of Compromise (IOCs)", 1)[1].split("## 5.", 1)[0]
            self.assertNotIn("VC_redist", sec2)
            self.assertNotIn("MOBSYNC", sec2)
            self.assertNotIn("Intel(R", sec2)
            self.assertNotIn("Intel(R", sec4)

            # Verifier must pass cleanly with 0 defects
            v_res = agent.verifier_node({
                "session_id": cid,
                "master_report": report,
                "extracted_hostnames": canonical_hosts,
                "enable_verification_loop": True,
                "iteration_count": 0
            })
            self.assertTrue(v_res["verification_passed"], f"Unexpected verifier feedback: {v_res['audit_feedback']}")

            # Also verify EVTX-only report (no LNK/MFT files at all) passes Section 5.6 verifier boundary check!
            evtx_only_tel = {
                "timeline_events": [
                    {"timestamp": "2025-04-11 10:20:00", "hostname": "CORP-WEB01.acme.corp", "user": "webadmin", "description": "1102 - The audit log was cleared", "source": "EvtxECmd_Output.csv", "channel": "Security"}
                ],
                "host_telemetry": {
                    "CORP-WEB01.acme.corp": {
                        "logons": [], "failed_logons": [], "account_modifications": [],
                        "executions": [], "file_accesses": [], "network": [],
                        "threats": [{"timestamp": "2025-04-11 10:20:00", "hostname": "CORP-WEB01.acme.corp", "user": "webadmin", "description": "1102 - The audit log was cleared", "rule": "🚨 [Anti-Forensics Log Cleared]", "source": "EvtxECmd_Output.csv", "channel": "Security"}],
                        "registry_persistence": []
                    }
                },
                "confirmed_breaches": [], "pre_rename_hosts": {}, "timezone_notes": [], "observed_ips": {}
            }
            evtx_only_report = agent._infuse_real_telemetry(
                p1="", p2="", p3="",
                state={"session_id": cid + "_EVTX", "extracted_hostnames": canonical_hosts},
                telemetry=evtx_only_tel
            )
            v_evtx = agent.verifier_node({
                "session_id": cid + "_EVTX",
                "master_report": evtx_only_report,
                "extracted_hostnames": canonical_hosts,
                "enable_verification_loop": True,
                "iteration_count": 0
            })
            self.assertTrue(v_evtx["verification_passed"], f"EVTX-only verifier boundary bug: {v_evtx['audit_feedback']}")

            for temp_csv in [f"reports/Forensic_Timeline_{cid}.csv", f"reports/Forensic_Timeline_{cid}_EVTX.csv"]:
                if os.path.exists(temp_csv):
                    os.remove(temp_csv)


if __name__ == "__main__":
    unittest.main()
