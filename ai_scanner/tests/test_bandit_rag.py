"""
Unit and integration tests for Bandit SAST Engine, CWE Mapping, and Offline RAG Engine.
"""

import gc
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Ensure ai_scanner is on the Python path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app.core.rag_engine import (
    DEFAULT_SEMANTIC_DISTANCE_THRESHOLD,
    TIER_1_CWE,
    TIER_2_SEMANTIC,
    TIER_3_ZERO_SHOT,
    ChromaStorageConfig,
    RAGEngine,
    normalize_cwe_id,
    retrieve_context,
    retrieve_for_findings,
)
from app.core.scanner import BanditScanner, scan_code, scan_directory


class TestBanditScanner(unittest.TestCase):
    """Test suite for Bandit scanner integration and result formatting."""

    def setUp(self):
        self.scanner = BanditScanner()
        self.expected_keys = {
            "test_id",
            "cwe_id",
            "line_number",
            "code_snippet",
            "issue_severity",
            "issue_confidence",
        }

    def test_clean_code_returns_empty_list(self):
        """Clean Python code without security flaws should return no issues."""
        clean_code = (
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n\n"
            "print(add(2, 3))\n"
        )
        results = self.scanner.scan_code(clean_code)
        self.assertEqual(results, [])

    def test_empty_input_returns_empty_list(self):
        """Empty or whitespace-only code strings should safely return an empty list."""
        self.assertEqual(self.scanner.scan_code(""), [])
        self.assertEqual(self.scanner.scan_code("   \n\t  "), [])

    def test_command_injection_detection(self):
        """Verify command injection (B602 / CWE-78) is detected with correct metadata."""
        vuln_code = (
            "import subprocess\n"
            "def run_cmd(user_arg):\n"
            "    subprocess.Popen(user_arg, shell=True)\n"
        )
        results = self.scanner.scan_code(vuln_code)
        self.assertTrue(len(results) > 0)

        # Check that expected keys exist in every finding
        for item in results:
            self.assertEqual(set(item.keys()), self.expected_keys)

        # Specifically find B602
        b602_items = [r for r in results if r["test_id"] == "B602"]
        self.assertEqual(len(b602_items), 1)
        b602 = b602_items[0]

        self.assertEqual(b602["cwe_id"], "CWE-78")
        self.assertEqual(b602["line_number"], 3)
        self.assertIn("subprocess.Popen(user_arg, shell=True)", b602["code_snippet"])
        self.assertIn(b602["issue_severity"], ["LOW", "MEDIUM", "HIGH"])
        self.assertIn(b602["issue_confidence"], ["LOW", "MEDIUM", "HIGH"])

    def test_hardcoded_password_detection(self):
        """Verify hardcoded passwords (B105 / CWE-259) are detected."""
        vuln_code = (
            "def authenticate():\n"
            "    secret_token = 'SuperSecret123!'\n"
            "    return secret_token\n"
        )
        results = self.scanner.scan_code(vuln_code)
        b105_items = [r for r in results if r["test_id"] == "B105"]
        self.assertTrue(len(b105_items) >= 1)
        b105 = b105_items[0]

        self.assertEqual(b105["cwe_id"], "CWE-259")
        self.assertEqual(b105["line_number"], 2)
        self.assertIn("secret_token = 'SuperSecret123!'", b105["code_snippet"])

    def test_milestone_check_script(self):
        """Verify the milestone sample script (hardcoded password + Popen shell=True)."""
        code = (
            "import subprocess\n\n"
            "password = \"supersecretpassword123\"\n"
            "subprocess.Popen(\"ls -la\", shell=True)\n"
        )
        results = scan_code(code)
        test_ids = {r["test_id"] for r in results}
        cwe_ids = {r["cwe_id"] for r in results}

        self.assertIn("B105", test_ids)
        self.assertIn("B602", test_ids)
        self.assertIn("CWE-259", cwe_ids)
        self.assertIn("CWE-78", cwe_ids)

    def test_scan_directory(self):
        """Verify recursive folder scanning across sample vulnerable scripts."""
        sample_dir = os.path.join(os.path.dirname(__file__), "sample_vuln_code")
        results = scan_directory(sample_dir)
        self.assertTrue(len(results) >= 3)
        # Check that filename is included when scanning directories
        for item in results:
            self.assertIn("filename", item)
            self.assertIn("test_id", item)
            self.assertIn("cwe_id", item)
            self.assertIn("line_number", item)
            self.assertIn("code_snippet", item)


class _DummyStorageHook:
    """Minimal mock of Seth's storage_crypto hook for testing lifecycle coordination."""

    def __init__(self):
        self.prepared: list[tuple[Path, bool]] = []
        self.sealed: list[tuple[Path, bool]] = []

    def prepare_chroma_dir(self, db_dir: Path, key):
        self.prepared.append((db_dir, bool(key)))

    def seal_chroma_dir(self, db_dir: Path, key):
        self.sealed.append((db_dir, bool(key)))


class TestRAGEngine(unittest.TestCase):
    """Test suite for offline ChromaDB RAG indexing and CWE-filtered retrieval."""

    def test_cwe_normalization(self):
        """Normalize diverse CWE formats cleanly into canonical CWE-N strings."""
        self.assertEqual(normalize_cwe_id(78), "CWE-78")
        self.assertEqual(normalize_cwe_id("78"), "CWE-78")
        self.assertEqual(normalize_cwe_id("cwe-089"), "CWE-89")
        self.assertEqual(normalize_cwe_id("CWE-259"), "CWE-259")
        self.assertEqual(normalize_cwe_id(None), "CWE-UNKNOWN")
        self.assertEqual(normalize_cwe_id("invalid"), "CWE-UNKNOWN")

    def test_isolated_db_dir_and_encryption_config(self):
        """Verify CHROMA_DB_DIR, CHROMA_ENCRYPTION_KEY handling, and isolated indexing."""
        temp_dir = tempfile.mkdtemp(prefix="rag_isolated_")
        fake_secret = "unit-test-aes256-key-do-not-leak"
        hook = _DummyStorageHook()
        engine = None
        try:
            with mock.patch.dict(
                os.environ,
                {
                    "CHROMA_DB_DIR": temp_dir,
                    "CHROMA_ENCRYPTION_KEY": fake_secret,
                },
            ):
                cfg = ChromaStorageConfig(
                    collection_name="test_isolated_kb",
                    storage_hook=hook,
                )
                self.assertEqual(cfg.db_dir, Path(temp_dir))
                self.assertTrue(cfg.has_encryption_key)
                self.assertNotIn(fake_secret, repr(cfg))

                engine = RAGEngine(config=cfg)
                self.assertEqual(len(hook.prepared), 1)
                self.assertEqual(hook.prepared[0], (Path(temp_dir), True))

                summary = engine.index_processed_data(
                    max_sections_per_sheet=1,
                    max_cvefixes_per_cwe=1,
                    max_cves_per_cwe=1,
                )
                self.assertGreater(summary["total_chunks"], 0)
                self.assertIn("CWE-78", summary["cwes_indexed"])

                res = engine.retrieve_context(
                    "CWE-78",
                    "subprocess.Popen(user_cmd, shell=True)",
                    top_k=3,
                )
                self.assertTrue(res["filter_applied"])
                self.assertGreater(res["total_matches"], 0)
                for chunk in res["chunks"]:
                    self.assertEqual(chunk["cwe_id"], "CWE-78")

                engine.close()
                self.assertEqual(len(hook.sealed), 1)
        finally:
            engine = None
            gc.collect()
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_deterministic_cwe_filtering_on_core_cwes(self):
        """Verify metadata filtering returns matching CWE docs and Python patches."""
        cases = [
            ("CWE-78", "subprocess.Popen(f'ping -c 1 {host}', shell=True)"),
            ("CWE-89", "cursor.execute(f\"SELECT * FROM users WHERE username = '{username}'\")"),
            ("CWE-259", "DB_PASSWORD = 'SuperSecretPassword2026!'"),
            ("CWE-327", "digest = hashlib.md5(data).hexdigest()"),
            ("CWE-502", "obj = pickle.loads(base64.b64decode(raw_cookie))"),
        ]
        for cwe_id, snippet in cases:
            with self.subTest(cwe_id=cwe_id):
                result = retrieve_context(cwe_id=cwe_id, code_snippet=snippet, top_k=5)
                self.assertEqual(result["cwe_id"], cwe_id)
                self.assertEqual(result["retrieval_tier"], TIER_1_CWE)
                self.assertTrue(result["filter_applied"])
                self.assertFalse(result["zero_shot_guardrail"])
                self.assertGreater(result["total_matches"], 0)
                self.assertTrue(result["formatted_context"])

                doc_types = set()
                for chunk in result["chunks"]:
                    self.assertEqual(chunk["cwe_id"], cwe_id)
                    doc_types.add(chunk["doc_type"])

                self.assertIn("code_patch", doc_types)
                self.assertTrue(
                    doc_types.intersection({"cwe_guidance", "owasp_cheatsheet", "owasp_top10"}),
                    f"Expected guidance/OWASP chunk for {cwe_id}, got {doc_types}",
                )

    def test_tier2_semantic_fallback_respects_distance_threshold(self):
        """Unknown/unindexed CWEs with close semantic matches (< 0.6) should use Tier 2."""
        for cwe in ("CWE-UNKNOWN", "CWE-999999"):
            with self.subTest(cwe=cwe):
                res = retrieve_context(
                    cwe_id=cwe,
                    code_snippet="subprocess.Popen(user_input, shell=True)",
                    top_k=3,
                )
                self.assertFalse(res["filter_applied"])
                self.assertEqual(res["retrieval_tier"], TIER_2_SEMANTIC)
                self.assertFalse(res["zero_shot_guardrail"])
                self.assertEqual(res["semantic_threshold"], DEFAULT_SEMANTIC_DISTANCE_THRESHOLD)
                self.assertGreater(res["total_matches"], 0)
                self.assertEqual(len(res["chunks"]), res["total_matches"])
                for chunk in res["chunks"]:
                    self.assertLess(chunk["distance"], DEFAULT_SEMANTIC_DISTANCE_THRESHOLD)

    def test_tier3_zero_shot_guardrail_when_above_threshold(self):
        """Unmapped CWEs with no semantic match under threshold should activate Tier 3 guardrail."""
        res = retrieve_context(
            cwe_id="CWE-999999",
            code_snippet="banana_smoothie_recipe = ['mango', 'oat_milk', 'ice']",
            top_k=3,
        )
        self.assertFalse(res["filter_applied"])
        self.assertEqual(res["retrieval_tier"], TIER_3_ZERO_SHOT)
        self.assertTrue(res["zero_shot_guardrail"])
        self.assertEqual(res["total_matches"], 0)
        self.assertEqual(res["chunks"], [])
        self.assertIn("NO-INVENTED-CVSS GUARDRAIL", res["formatted_context"])

        # Also verify explicit strict threshold forces Tier 3 even for security-like snippets
        res_strict = retrieve_context(
            cwe_id="CWE-UNKNOWN",
            code_snippet="subprocess.Popen(user_input, shell=True)",
            top_k=3,
            semantic_threshold=0.01,
        )
        self.assertEqual(res_strict["retrieval_tier"], TIER_3_ZERO_SHOT)
        self.assertTrue(res_strict["zero_shot_guardrail"])
        self.assertEqual(res_strict["chunks"], [])


class TestBanditToRAGPipeline(unittest.TestCase):
    """End-to-end integration tests piping Bandit SAST findings into RAG retrieval."""

    def test_sample_vuln_code_bandit_to_rag(self):
        """Scan sample_vuln_code/ with Bandit and enrich each finding with RAG context."""
        sample_dir = os.path.join(os.path.dirname(__file__), "sample_vuln_code")
        findings = scan_directory(sample_dir)
        self.assertGreaterEqual(len(findings), 3)

        enriched = retrieve_for_findings(findings, top_k=4)
        self.assertEqual(len(enriched), len(findings))

        found_cwes = {item["cwe_id"] for item in enriched}
        self.assertTrue({"CWE-78", "CWE-89", "CWE-259"}.issubset(found_cwes))

        for item in enriched:
            rag_ctx = item.get("rag_context", {})
            self.assertEqual(rag_ctx.get("cwe_id"), item["cwe_id"])
            self.assertTrue(rag_ctx.get("filter_applied"))
            self.assertGreater(rag_ctx.get("total_matches", 0), 0)
            for chunk in rag_ctx["chunks"]:
                self.assertEqual(chunk["cwe_id"], item["cwe_id"])


if __name__ == "__main__":
    unittest.main()
