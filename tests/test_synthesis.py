# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - Synthesis Engine Unit Tests
# ==============================================================================

import unittest
from core.agents.synthesis_agent import is_valid_hostname
from core.utils import extract_evtx_account_roles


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


if __name__ == "__main__":
    unittest.main()
