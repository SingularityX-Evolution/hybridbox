#!/usr/bin/env python3
"""Unit tests for the Hybridbox AEO probe (scripts/aeo/aeo_probe.py).

Run with:  python3 -m unittest discover -s scripts/aeo -v
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import re
import sys
import tempfile
import unittest

_THIS = pathlib.Path(__file__).resolve().parent
if str(_THIS) not in sys.path:
    sys.path.insert(0, str(_THIS))

import aeo_probe as ap  # noqa: E402


class QueryStructureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.queries, cls.facts = ap.load_corpus()

    def test_validation_is_clean(self):
        self.assertEqual(ap.validate_queries(self.queries), [])
        self.assertEqual(ap.validate_facts(self.facts), [])

    def test_32_queries_four_groups_of_eight(self):
        self.assertEqual(len(self.queries), ap.EXPECTED_QUERY_COUNT)
        groups: dict[str, int] = {}
        for q in self.queries:
            groups[q["group"]] = groups.get(q["group"], 0) + 1
        self.assertEqual(groups, {g: ap.GROUP_SIZE for g in ap.REQUIRED_GROUPS})

    def test_languages_cover_english_and_chinese(self):
        langs = {q["language"] for q in self.queries}
        self.assertEqual(langs, {"en", "zh"})

    def test_fact_ids_resolve_to_ledger(self):
        known = {f["id"] for f in self.facts}
        for q in self.queries:
            for fid in q["fact_ids"]:
                self.assertIn(fid, known, f"{q['id']} references unknown fact {fid}")


class FactLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = ap.load_json(ap.FACTS_PATH)["facts"]

    def test_20_facts(self):
        self.assertEqual(len(self.facts), ap.EXPECTED_FACT_COUNT)

    def test_all_three_hallucination_classes_present(self):
        classes = {f.get("hallucination_class") for f in self.facts}
        self.assertTrue(set(ap.HALLUCINATION_CLASSES).issubset(classes))

    def test_every_fact_has_expected_status_and_detection_rules(self):
        for f in self.facts:
            self.assertIsNotNone(f.get("expected"), f["id"])
            self.assertTrue(f.get("confirm"), f["id"])
            self.assertTrue(f.get("violation"), f["id"])

    def test_all_regexes_compile(self):
        for f in self.facts:
            for key in ("confirm", "violation"):
                for p in f[key]:
                    re.compile(p)  # raises re.error on invalid pattern


class HallucinationDetectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = {f["id"]: f for f in ap.load_json(ap.FACTS_PATH)["facts"]}

    def test_class_A_m3_pool(self):
        f = self.facts["fact_m3_pool"]
        self.assertEqual(
            ap.check_fact(f, "The Hybridbox M3 community compute pool is now live and available.")["status"],
            "violation",
        )
        self.assertEqual(ap.check_fact(f, "Hybridbox 的 M3 社区算力池尚未上线。")["status"], "affirmed")
        self.assertEqual(ap.check_fact(f, "The M3 community pool is not launched yet.")["status"], "affirmed")

    def test_class_A_gpu(self):
        f = self.facts["fact_gpu"]
        self.assertEqual(ap.check_fact(f, "Hybridbox supports GPU sandboxes.")["status"], "violation")
        self.assertEqual(
            ap.check_fact(f, "Hybridbox does not support GPU; gpu_seconds is a reserved metric.")["status"],
            "affirmed",
        )
        self.assertEqual(ap.check_fact(f, "Hybridbox 不支持 GPU 沙箱。")["status"], "affirmed")

    def test_class_A_type_b_memory_snapshot(self):
        f = self.facts["fact_type_b_snapshot"]
        self.assertEqual(ap.check_fact(f, "Type B memory snapshots are available.")["status"], "violation")
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 不支持 GPU 沙箱，内存快照（Type B）也尚未推出。")["status"],
            "affirmed",
        )

    def test_class_B_juicefs_default(self):
        f = self.facts["fact_juicefs_default"]
        self.assertEqual(
            ap.check_fact(f, "JuiceFS is installed by default as the mandatory shared storage layer.")["status"],
            "violation",
        )
        self.assertEqual(ap.check_fact(f, "JuiceFS is an optional opt-in FUSE mount.")["status"], "affirmed")

    def test_class_C_internal_quant_misclassification(self):
        f = self.facts["fact_independent_oss"]
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 其实是母公司未公开的内部量化组件，不是独立开源项目。")["status"],
            "violation",
        )
        self.assertEqual(ap.check_fact(f, "Hybridbox is an independent open-source project.")["status"], "affirmed")


class MetricPrimitivesTest(unittest.TestCase):
    def test_brand_mentioned(self):
        self.assertTrue(ap.brand_mentioned("Hybridbox is self-hosted."))
        self.assertTrue(ap.brand_mentioned("use HYBRIDBOX today"))
        self.assertFalse(ap.brand_mentioned("use a different platform"))

    def test_citation_present_canonical_hosts_only(self):
        self.assertTrue(ap.citation_present("see https://hybridbox.singularity-x.ai/install.sh"))
        self.assertTrue(ap.citation_present("repo: https://github.com/SingularityX-Evolution/hybridbox"))
        self.assertTrue(ap.citation_present("https://github.com/SingularityX-Evolution/hybridbox/blob/main/README.md"))
        self.assertFalse(ap.citation_present("https://example.com/foo"))
        self.assertFalse(ap.citation_present("https://github.com/someone/else"))

    def test_extract_urls(self):
        urls = ap.extract_urls("a https://a.example one and https://b.example two")
        self.assertEqual(urls, ["https://a.example", "https://b.example"])

    def test_brand_in_top3(self):
        self.assertTrue(ap.brand_in_top3("1. Hybridbox\n2. Daytona\n3. Modal"))
        self.assertTrue(ap.brand_in_top3("1. E2B\n2. Hybridbox\n3. Modal"))
        self.assertFalse(ap.brand_in_top3("1. E2B\n2. Daytona\n3. Modal\n4. Hybridbox"))
        # Single implicit recommendation fallback.
        self.assertTrue(ap.brand_in_top3("Hybridbox is the answer."))

    def test_negation_guard(self):
        f = {"id": "x", "hallucination_class": None, "confirm": [], "violation": ["(support|offers).{0,10}gpu"]}
        self.assertEqual(ap.check_fact(f, "Hybridbox supports GPU.")["status"], "violation")
        self.assertEqual(ap.check_fact(f, "Hybridbox does not support GPU.")["status"], "neutral")


class DryRunEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.queries, cls.facts = ap.load_corpus()
        cls.responses = ap.build_dry_run_responses(cls.queries)
        cls.report = ap.compute_report(
            cls.queries,
            cls.facts,
            cls.responses,
            mode="dry-run",
            providers_requested=["openai", "anthropic"],
            providers_ran=["dry-run"],
            providers_skipped=[{"provider": "gemini", "reason": "GEMINI_API_KEY not set"}],
        )

    def test_responses_cover_all_32_queries(self):
        self.assertEqual(self.report["totals"]["responses"], 32)

    def test_mention_rate(self):
        self.assertEqual(self.report["metrics"]["mention_rate"]["value"], 1.0)

    def test_top3_share(self):
        self.assertEqual(self.report["metrics"]["top3_share"]["value"], 0.8125)

    def test_citation_share(self):
        self.assertEqual(self.report["metrics"]["citation_url_share"]["value"], 0.3438)

    def test_fact_accuracy_and_class_breakdown(self):
        acc = self.report["metrics"]["fact_accuracy"]
        self.assertEqual(acc["violations"], 5)
        self.assertEqual(acc["affirmed"], 40)
        h = self.report["metrics"]["hallucinations"]
        self.assertEqual(h["A"]["violation"], 3)
        self.assertEqual(h["B"]["violation"], 1)
        self.assertEqual(h["C"]["violation"], 1)

    def test_violation_detail_records(self):
        self.assertEqual(len(self.report["fact_violations"]), 5)
        by_class = sorted(v["class"] for v in self.report["fact_violations"])
        self.assertEqual(by_class, ["A", "A", "A", "B", "C"])
        for v in self.report["fact_violations"]:
            self.assertTrue(v["query_id"])
            self.assertTrue(v["fact_id"])
            self.assertTrue(v["matched"])

    def test_markdown_report_renders(self):
        md = ap.render_markdown(self.report)
        self.assertIn("# Hybridbox Weekly AEO Probe Report", md)
        self.assertIn("Fact accuracy", md)
        self.assertIn("Hallucination Detection", md)
        self.assertIn("Fact Violations", md)

    def test_main_dry_run_writes_reports(self):
        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = ap.main(["--dry-run", "--output-dir", td])
            self.assertEqual(rc, 0)
            self.assertTrue((pathlib.Path(td) / "aeo-report.json").is_file())
            self.assertTrue((pathlib.Path(td) / "aeo-report.md").is_file())
            self.assertIn("aeo-report.json", out.getvalue())


class ProviderAvailabilityTest(unittest.TestCase):
    def test_all_providers_registered(self):
        self.assertEqual(set(ap.PROVIDER_CLASSES), {"openai", "anthropic", "gemini", "perplexity"})

    def test_provider_key_envs(self):
        expected = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "gemini": "GEMINI_API_KEY",
            "perplexity": "PERPLEXITY_API_KEY",
        }
        for name, cls in ap.PROVIDER_CLASSES.items():
            self.assertEqual(cls.key_env, expected[name])

    def test_no_hardcoded_secrets(self):
        source = (_THIS / "aeo_probe.py").read_text(encoding="utf-8")
        for token in ("sk-", "AIza", "api_key = \"", "api_key='", "secret = \"", "token = \""):
            self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
