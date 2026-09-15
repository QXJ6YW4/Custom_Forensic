# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# AE_Forensic_AI - QA Service Unit Tests
# ==============================================================================

import unittest
import os
import tempfile
from core.services.qa_service import ForensicQAService
from core.repositories.sqlite_db import ForensicDB


class TestForensicQAService(unittest.TestCase):
    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_db.name
        self.temp_db.close()
        self.qa = ForensicQAService(db_path=self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_retrieve_multi_source_context(self):
        db = ForensicDB(db_path=self.db_path)
        db.create_case("CASE-001", "Test Investigation")
        
        ctx, sources = self.qa.retrieve_context(
            query="What files were accessed on CITADEL-DC01?",
            case_id="CASE-001",
            active_report_text="## 2. Critical Findings\n| Finding | Target |\n| C:\\FileShare\\ | High |"
        )
        self.assertIsNotNone(ctx)
        self.assertTrue(len(sources) > 0)

    def test_playbook_knowledge_retrieval(self):
        playbook_text = self.qa._load_threat_playbooks()
        self.assertIsInstance(playbook_text, str)

    def test_answer_question_multi_turn(self):
        ans, sources = self.qa.answer_question(
            query="What are the verified compromised hostnames?",
            active_report_text="### Host: CITADEL-DC01.C137.LOCAL\nObserved in password spraying.",
            model_name="non_existent_model_for_deterministic_fallback"
        )
        self.assertIn("CITADEL-DC01.C137.LOCAL", ans)
        self.assertNotIn("* Tone:", ans)
        self.assertNotIn("Analyze Provided Evidence:", ans)

    def test_combined_host_and_user_query_no_unbound_local_error(self):
        """Verify that asking about both hosts and users does not trigger UnboundLocalError on admin_users."""
        ans, sources = self.qa.answer_question(
            query="Which hosts and users were compromised?",
            active_report_text="### Host: CITADEL-DC01.C137.LOCAL\nTarget User: Administrator\nTarget User: mortysmith",
            model_name="non_existent_model_for_deterministic_fallback"
        )
        self.assertIn("CITADEL-DC01.C137.LOCAL", ans)
        self.assertIn("Administrator", ans)
        self.assertIn("mortysmith", ans)


if __name__ == "__main__":
    unittest.main()
