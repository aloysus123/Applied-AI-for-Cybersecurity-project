"""
Unit tests for the local SQLite ScanDatabase layer (`app.core.database`).
"""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure ai_scanner is on the Python path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app.core.database import ScanDatabase


def _sample_report(
    target: str = "payment_api.py",
    model: str = "qwen2.5-coder:7b",
    tp_severity: str = "High",
    include_fp: bool = True,
) -> dict:
    results = [
        {
            "finding": {
                "test_id": "B602",
                "cwe_id": "CWE-78",
                "line_number": 12,
                "issue_severity": "HIGH",
                "issue_confidence": "HIGH",
            },
            "verdict": "True Positive",
            "confidence": "High",
            "contextual_risk": {
                "severity": tp_severity,
                "cvss_estimate": 8.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "rationale": "Untrusted input reaches shell=True.",
            },
            "remediation_explanation": "Use list arguments with shell=False.",
            "patched_code": "subprocess.run(['ping', '-c', '1', host], shell=False)",
            "patch_verification": {"status": "passed", "retries_used": 0, "escalate_to_chat": False},
        }
    ]
    if include_fp:
        results.append({
            "finding": {
                "test_id": "B105",
                "cwe_id": "CWE-259",
                "line_number": 20,
                "issue_severity": "LOW",
                "issue_confidence": "MEDIUM",
            },
            "verdict": "False Positive",
            "confidence": "High",
            "contextual_risk": {
                "severity": "Low",
                "cvss_estimate": None,
                "cvss_vector": "",
                "rationale": "UI prompt string, not a real password.",
            },
            "remediation_explanation": "No fix required.",
            "patched_code": "",
            "patch_verification": {"status": "skipped", "retries_used": 0, "escalate_to_chat": False},
        })

    return {
        "target": target,
        "model": model,
        "summary": {
            "total_findings": 3 if include_fp else 1,
            "grouped_findings": len(results),
            "findings_merged": 1 if include_fp else 0,
            "analyzed": len(results),
            "true_positives": 1,
            "false_positives": 1 if include_fp else 0,
            "needs_review": 0,
            "errors": 0,
            "patches_verified": 1,
            "patches_failed": 0,
            "patches_skipped": 1 if include_fp else 0,
            "total_patch_retries": 0,
        },
        "timing": {
            "sast_ms": 120.0,
            "rag_ms": 45.0,
            "llm_ms": 1500.0,
            "total_ms": 1665.0,
            "total_seconds": 1.67,
        },
        "results": results,
    }


class TestScanDatabase(unittest.TestCase):
    """Test user-scoped scan storage, isolation, dashboard metrics, and chat history."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="scan_db_test_")
        self.db_path = Path(self.temp_dir) / "test_app.db"
        self.db = ScanDatabase(db_path=self.db_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_user_creation_and_lookup(self):
        user = self.db.create_user("aloysius", role="developer")
        self.assertEqual(user["username"], "aloysius")
        self.assertEqual(user["role"], "developer")

        fetched = self.db.get_user_by_id(user["id"])
        self.assertEqual(fetched["username"], "aloysius")

        same = self.db.get_or_create_user("aloysius")
        self.assertEqual(same["id"], user["id"])

        with self.assertRaises(ValueError):
            self.db.create_user("bob", role="superuser")

    def test_save_list_get_delete_and_user_isolation(self):
        alice = self.db.create_user("alice")
        bob = self.db.create_user("bob")

        scan_id = self.db.save_scan(
            user_id=alice["id"],
            target_name="payment_api.py",
            report=_sample_report(),
            source_type="file",
        )
        self.assertGreater(scan_id, 0)

        # Alice can see her scan; Bob cannot
        alice_scans = self.db.list_scans(user_id=alice["id"])
        bob_scans = self.db.list_scans(user_id=bob["id"])
        self.assertEqual(len(alice_scans), 1)
        self.assertEqual(len(bob_scans), 0)
        self.assertNotIn("report_json", alice_scans[0])
        self.assertEqual(alice_scans[0]["highest_severity"], "High")

        # Row-level ownership on get_scan and delete_scan
        self.assertIsNone(self.db.get_scan(scan_id=scan_id, user_id=bob["id"]))
        self.assertFalse(self.db.delete_scan(scan_id=scan_id, user_id=bob["id"]))

        detail = self.db.get_scan(scan_id=scan_id, user_id=alice["id"])
        self.assertIsNotNone(detail)
        self.assertEqual(detail["target_name"], "payment_api.py")
        self.assertEqual(len(detail["report"]["results"]), 2)

        self.assertTrue(self.db.delete_scan(scan_id=scan_id, user_id=alice["id"]))
        self.assertIsNone(self.db.get_scan(scan_id=scan_id, user_id=alice["id"]))

    def test_dashboard_metrics_aggregation(self):
        dev = self.db.create_user("alex")
        self.db.save_scan(dev["id"], "auth_service.py", _sample_report("auth_service.py", tp_severity="Critical", include_fp=True))
        self.db.save_scan(dev["id"], "data_pipeline.py", _sample_report("data_pipeline.py", tp_severity="Medium", include_fp=False))

        metrics = self.db.get_dashboard_metrics(user_id=dev["id"])
        self.assertEqual(metrics["total_scans"], 2)
        self.assertEqual(metrics["true_positives"], 2)
        self.assertEqual(metrics["false_positives"], 1)
        self.assertEqual(metrics["false_positive_rate"], 33.3)
        # False Positive LOW finding should NOT be counted in open risk_distribution
        self.assertEqual(
            metrics["risk_distribution"],
            {"Critical": 1, "High": 0, "Medium": 1, "Low": 0},
        )
        self.assertLess(metrics["security_posture_score"], 100)
        self.assertEqual(len(metrics["findings_trend"]), 2)
        self.assertEqual(metrics["findings_trend"][0]["target_name"], "auth_service.py")
        self.assertEqual(metrics["findings_trend"][1]["target_name"], "data_pipeline.py")
        self.assertEqual(len(metrics["recent_scans"]), 2)

    def test_chat_messages_scoped_to_scan_and_user(self):
        alice = self.db.create_user("alice")
        bob = self.db.create_user("bob")
        scan_id = self.db.save_scan(alice["id"], "app.py", _sample_report())

        self.db.add_chat_message(scan_id, alice["id"], "user", "Why is shell=True dangerous?", finding_index=0)
        self.db.add_chat_message(scan_id, alice["id"], "assistant", "It allows command injection.", finding_index=0)

        # Bob cannot post to Alice's scan
        with self.assertRaises(PermissionError):
            self.db.add_chat_message(scan_id, bob["id"], "user", "Trying to access Alice's scan")

        msgs = self.db.get_chat_messages(scan_id=scan_id, user_id=alice["id"], finding_index=0)
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["role"], "user")
        self.assertEqual(msgs[1]["role"], "assistant")


if __name__ == "__main__":
    unittest.main()
