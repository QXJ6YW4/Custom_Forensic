import unittest
import os
import glob
from core.agents.synthesis_agent import (
    parse_all_specialist_telemetry,
    SynthesisAgent
)

class TestTimelineMultiDayCompleteness(unittest.TestCase):
    def setUp(self):
        self.canonical_hosts = [
            "CITADEL-DC01.C137.local",
            "WIN-E0PO207ERMD.C137.local",
            "WIN-HRJHA99CCDO",
            "DESKTOP-SDN1RPT"
        ]
        # Load actual specialist reports from latest session if available
        sessions = sorted(glob.glob("Analysis_Database/session_*"))
        self.raw_reports = {}
        if sessions:
            latest = sessions[-1]
            for rpath in sorted(glob.glob(f"{latest}/agent_reports/*.md")):
                fname = os.path.basename(rpath)
                with open(rpath, "r", errors="ignore") as f:
                    self.raw_reports[fname] = f.read()

    def test_multi_day_telemetry_extraction(self):
        """Verify that telemetry parser extracts events spanning all incident dates (2020-09-17, 18, 19)."""
        if not self.raw_reports or not os.path.exists("AE_Forensic.db"):
            self.skipTest("Requires analysis session reports and AE_Forensic.db")

        telemetry = parse_all_specialist_telemetry(
            self.raw_reports,
            self.canonical_hosts,
            db_path="AE_Forensic.db",
            case_id="session_test"
        )
        timeline = telemetry["timeline_events"]
        self.assertGreater(len(timeline), 100, "Timeline should contain all events without truncation")

        dates = set(ev["timestamp"][:10] for ev in timeline if ev.get("timestamp"))
        self.assertIn("2020-09-17", dates, "Day 1 (2020-09-17) must be present in timeline")
        self.assertIn("2020-09-18", dates, "Day 2 (2020-09-18) must be present in timeline")
        self.assertIn("2020-09-19", dates, "Day 3 (2020-09-19) must be present in timeline")

        # Verify zero epoch or placeholder timestamps
        for ev in timeline:
            ts = ev.get("timestamp", "")
            self.assertFalse(ts.startswith("1970-"), f"Epoch timestamp leaked: {ts}")
            self.assertFalse(ts.startswith("1969-"), f"Epoch timestamp leaked: {ts}")
            self.assertNotEqual(ts, "0000-00-00", f"Placeholder timestamp leaked: {ts}")
            self.assertNotIn(ev.get("hostname"), ["Unknown_Host", "General_Telemetry"])

    def test_stratified_timeline_context_building(self):
        """Verify that synthesis prompt context samples across all active incident dates without exceeding limits."""
        mock_events = []
        for d in ["2020-09-17", "2020-09-18", "2020-09-19"]:
            for h in range(50):
                mock_events.append({
                    "timestamp": f"{d} {h:02d}:00:00",
                    "hostname": "CITADEL-DC01.C137.local",
                    "user": "SYSTEM",
                    "description": f"EID 4624 - Successful Logon {h}",
                    "source": "EvtxECmd_Output.csv"
                })

        agent = SynthesisAgent(llm_engine=None)
        ctx = agent._build_stratified_timeline_context(mock_events, max_events=60)
        self.assertIn("2020-09-17", ctx)
        self.assertIn("2020-09-18", ctx)
        self.assertIn("2020-09-19", ctx)
        # Should be bounded to max_events
        line_count = len([l for l in ctx.splitlines() if l.startswith("- [")])
        self.assertLessEqual(line_count, 60)

    def test_infuse_real_telemetry_zero_truncation(self):
        """Verify that Section 3 table contains 100% of events across all days and exports companion CSV."""
        mock_events = []
        for d in ["2020-09-17", "2020-09-18", "2020-09-19"]:
            for h in range(40):
                mock_events.append({
                    "timestamp": f"{d} {h:02d}:00:00",
                    "hostname": "CITADEL-DC01.C137.local",
                    "user": "Administrator",
                    "description": f"Administrative Action {h}",
                    "source": "EvtxECmd_Output.csv"
                })

        telemetry = {
            "timeline_events": mock_events,
            "host_telemetry": {
                "CITADEL-DC01.C137.local": {
                    "logons": [], "failed_logons": [], "account_modifications": [],
                    "executions": [], "file_accesses": [], "network": [], "threats": []
                }
            }
        }
        agent = SynthesisAgent(llm_engine=None)
        state = {
            "session_id": "test_unit_run",
            "extracted_hostnames": ["CITADEL-DC01.C137.local"],
            "raw_agent_reports": {}
        }
        report = agent._infuse_real_telemetry(
            p1="## 1. Executive Summary\nExecutive summary content.",
            p2="## 3. Comprehensive Incident Timeline\nPlaceholder",
            p3="## 4. Indicators of Compromise (IOCs)\nIOCs",
            state=state,
            telemetry=telemetry
        )

        # Total 120 events must all be present in report table
        self.assertIn("2020-09-17", report)
        self.assertIn("2020-09-18", report)
        self.assertIn("2020-09-19", report)
        # Verify table has at least 120 data rows
        sec3_match = report.split("## 3. Comprehensive Incident Timeline")[1].split("## 4. Indicators of Compromise")[0]
        rows = [r for r in sec3_match.splitlines() if r.startswith("| 2020-09-")]
        self.assertEqual(len(rows), 120, "Section 3 must contain all 120 events without 100-cap truncation")

        # Verify companion CSV was created
        csv_path = "reports/Forensic_Timeline_test_unit_run.csv"
        self.assertTrue(os.path.exists(csv_path), "Companion CSV must be exported")
        if os.path.exists(csv_path):
            os.remove(csv_path)

    def test_timeline_markdown_table_formatting_resilience(self):
        """Verify that multiline descriptions with \r\n, \t, and | do not break markdown tables or cause || concatenation."""
        mock_events = [
            {
                "timestamp": "2020-09-17 17:52:03",
                "hostname": "WIN-E0PO207ERMD.C137.local",
                "user": "SYSTEM",
                "description": "5857 - WMI wmiprvse execution (PID: 1880)",
                "source": "EvtxECmd_Output.csv"
            },
            {
                "timestamp": "2020-09-17 17:52:37",
                "hostname": "WIN-E0PO207ERMD.C137.local",
                "user": "SYSTEM",
                # Simulated multiline PowerShell EID 403 payload with newlines, tabs, and raw pipes
                "description": "403 - Engine state is changed from Available to Stopped (Stopped| Available| \tNewEngineState=Stopped\r\n\tPreviousEngineState=Available\r\n\r\n\t)",
                "source": "EvtxECmd_Output.csv"
            },
            {
                "timestamp": "2020-09-17 17:54:52",
                "hostname": "WIN-E0PO207ERMD.C137.local",
                "user": "SYSTEM",
                "description": "5857 - WMI wmiprvse execution (PID: 1880)",
                "source": "EvtxECmd_Output.csv"
            },
            {
                "timestamp": "2020-09-17 17:57:13",
                "hostname": "WIN-E0PO207ERMD.C137.local",
                "user": "SYSTEM",
                # Stray label bullet that must be filtered out
                "description": "**Computer/Hostname:** WIN-E0PO207ERMD.C137.local",
                "source": "EvtxECmd_Output.csv"
            }
        ]

        telemetry = {
            "timeline_events": mock_events,
            "host_telemetry": {
                "WIN-E0PO207ERMD.C137.local": {
                    "logons": [], "failed_logons": [], "account_modifications": [],
                    "executions": [], "file_accesses": [], "network": [], "threats": []
                }
            }
        }
        agent = SynthesisAgent(llm_engine=None)
        state = {
            "session_id": "test_table_format",
            "extracted_hostnames": ["WIN-E0PO207ERMD.C137.local"],
            "raw_agent_reports": {}
        }
        report = agent._infuse_real_telemetry(
            p1="## 1. Executive Summary\nExecutive summary content.",
            p2="## 3. Comprehensive Incident Timeline\nPlaceholder",
            p3="## 4. Indicators of Compromise (IOCs)\nIOCs",
            state=state,
            telemetry=telemetry
        )

        sec3 = report.split("## 3. Comprehensive Incident Timeline")[1].split("## 4. Indicators of Compromise")[0]
        sec3_lines = [l.strip() for l in sec3.splitlines() if l.strip()]

        # Filter lines that belong to table
        table_lines = [l for l in sec3_lines if l.startswith("|")]
        self.assertGreaterEqual(len(table_lines), 4, "Table header + delimiter + data rows")
        
        # Verify table header and separator
        self.assertEqual(table_lines[0], "| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |")
        self.assertEqual(table_lines[1], "|---|---|---|---|---|")

        # Verify all data rows are strictly single lines with exactly 5 columns (6 pipes)
        for r in table_lines[2:]:
            self.assertTrue(r.startswith("|") and r.endswith("|"), f"Row does not start/end with pipe: {r}")
            self.assertEqual(r.count("|"), 6, f"Row must have exactly 5 columns (6 pipes): {r}")
            self.assertNotIn("||", r, f"Row has merged double pipes: {r}")
            self.assertNotIn("\n", r, f"Row has embedded newline: {r}")
            self.assertNotIn("\r", r, f"Row has embedded carriage return: {r}")
            self.assertNotIn("\t", r, f"Row has embedded tab: {r}")
            self.assertFalse(r.startswith("| 2020-09-17 17:57:13 | WIN-E0PO207ERMD.C137.local | SYSTEM | **Computer/Hostname:"), "Stray label row must be filtered")

        # Verify EID 403 row contains sanitized description on a single line
        row_403 = [r for r in table_lines if "17:52:37" in r][0]
        self.assertIn("Engine state is changed from Available to Stopped", row_403)
        self.assertIn("NewEngineState=Stopped", row_403)
        self.assertIn("PreviousEngineState=Available", row_403)

        # Verify companion CSV was cleaned up
        csv_path = "reports/Forensic_Timeline_test_table_format.csv"
        if os.path.exists(csv_path):
            os.remove(csv_path)

        # Test _validate_table_columns with merged rows (||)
        merged_sample = (
            "## 3. Comprehensive Incident Timeline\n"
            "| Timestamp (UTC) | Hostname | User | Event / Activity Description | Source File |\n"
            "|---|---|---|---|---|\n"
            "| 2020-09-17 17:54:52 | WIN-E0PO207ERMD.C137.local | SYSTEM | 5857 - WMI (PID: 1880) | EvtxECmd.csv || 2020-09-17 17:54:54 | WIN-E0PO207ERMD.C137.local | SYSTEM | 5857 - WMI (PID: 2460) | EvtxECmd.csv |\n"
        )
        validated = agent._validate_table_columns(merged_sample, expected_cols=5, table_header_fragment="Timestamp")
        v_lines = [l.strip() for l in validated.splitlines() if l.strip().startswith("|")]
        # Header (1) + Delimiter (1) + 2 separate split rows = 4 rows
        self.assertEqual(len(v_lines), 4, f"Merged row should have been split into 2 separate rows: {validated}")
        self.assertNotIn("||", validated)

if __name__ == "__main__":
    unittest.main()
