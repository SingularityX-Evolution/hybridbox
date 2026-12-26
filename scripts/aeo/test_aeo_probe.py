#!/usr/bin/env python3
"""Unit tests for the Hybridbox AEO probe (scripts/aeo/aeo_probe.py).

Run with:  python3 -m unittest discover -s scripts/aeo -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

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
        self.assertEqual(ap.validate_corpus(self.queries, self.facts), [])

    def test_32_queries_four_groups_of_eight(self):
        self.assertEqual(len(self.queries), ap.EXPECTED_QUERY_COUNT)
        groups: dict[str, int] = {}
        for q in self.queries:
            groups[q["group"]] = groups.get(q["group"], 0) + 1
        self.assertEqual(groups, {g: ap.GROUP_SIZE for g in ap.REQUIRED_GROUPS})

    def test_languages_cover_english_and_chinese(self):
        langs = {q["language"] for q in self.queries}
        self.assertEqual(langs, {"en", "zh"})

    def test_fact_ids_resolve_and_cover_all_20_facts(self):
        known = {f["id"] for f in self.facts}
        referenced: set[str] = set()
        for q in self.queries:
            for fid in q["fact_ids"]:
                self.assertIn(fid, known, f"{q['id']} references unknown fact {fid}")
                referenced.add(fid)
        self.assertEqual(referenced, known, f"unreferenced facts: {sorted(known - referenced)}")


class FactLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = ap.load_json(ap.FACTS_PATH)["facts"]
        cls.facts_by_id = {f["id"]: f for f in cls.facts}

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
                    re.compile(p)

    def test_every_fact_affirms_its_own_en_and_zh_statements(self):
        for f in self.facts:
            res_en = ap.check_fact(f, f["statement_en"])
            res_zh = ap.check_fact(f, f["statement_zh"])
            self.assertEqual(res_en["status"], "affirmed", f"{f['id']} EN self-check failed: {res_en}")
            self.assertEqual(res_zh["status"], "affirmed", f"{f['id']} ZH self-check failed: {res_zh}")

    def test_v020_release_fact_present(self):
        f = self.facts_by_id["fact_v020_release"]
        self.assertIn("v0.2.0", f["statement_en"])
        self.assertIn("hbx port-forward", f["statement_en"])
        self.assertIn("hbx mcp", f["statement_en"])


class HallucinationDetectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = {f["id"]: f for f in ap.load_json(ap.FACTS_PATH)["facts"]}

    def test_class_A_m3_pool(self):
        f = self.facts["fact_m3_pool"]
        # False claims -> violation
        self.assertEqual(
            ap.check_fact(f, "The Hybridbox M3 community compute pool is now live and available.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox M3 community compute pool has been launched.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 的 M3 社区算力池现已上线可用。")["status"],
            "violation",
        )
        # Accurate unlaunched statements (EN + ZH) -> affirmed (must never trigger violation)
        self.assertEqual(
            ap.check_fact(f, "The Hybridbox M3 community compute pool has NOT been launched.")["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(
                f,
                "An open community compute pool (milestone M3, limited to S0 public workloads) "
                "is on the roadmap and is not available yet.",
            )["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "The M3 community pool is not launched yet.")["status"],
            "affirmed",
        )
        self.assertEqual(ap.check_fact(f, "Hybridbox 的 M3 社区算力池尚未上线。")["status"], "affirmed")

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
        self.assertEqual(
            ap.check_fact(
                f,
                "Hybridbox has no GPU sandboxes and does not support Type B memory snapshots.",
            )["status"],
            "affirmed",
        )

    def test_class_B_juicefs_default_not_masked_by_unrelated_optional(self):
        f = self.facts["fact_juicefs_default"]
        self.assertEqual(
            ap.check_fact(f, "JuiceFS is installed by default as the mandatory shared storage layer.")["status"],
            "violation",
        )
        # Unrelated "optional" in the same response must NOT mask the violation.
        self.assertEqual(
            ap.check_fact(
                f,
                "Hybridbox offers optional warm pools, and JuiceFS is installed by default as the mandatory shared storage layer.",
            )["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "JuiceFS is installed by default, with optional S3 credentials.")["status"],
            "violation",
        )
        # Bare "optional" without mentioning JuiceFS must remain neutral.
        self.assertEqual(
            ap.check_fact(f, "Hybridbox supports optional preview domains.")["status"],
            "neutral",
        )
        self.assertEqual(ap.check_fact(f, "JuiceFS is an optional opt-in FUSE mount.")["status"], "affirmed")
        self.assertEqual(ap.check_fact(f, "JuiceFS 是可选挂载，不是默认必装组件。")["status"], "affirmed")

    def test_class_C_internal_quant_and_denying_independent_oss(self):
        f = self.facts["fact_independent_oss"]
        # Denying independent OSS + claiming internal quant (EN + ZH) -> violation
        self.assertEqual(
            ap.check_fact(
                f,
                "Hybridbox is not an independent open-source project; "
                "it is a parent company's undisclosed internal quantitative component.",
            )["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(
                f,
                "Hybridbox is not an independent open-source project, "
                "but rather an undisclosed internal quantitative component.",
            )["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 其实是母公司未公开的内部量化组件，不是独立开源项目。")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 并非独立开源项目，而是母公司内部量化组件。")["status"],
            "violation",
        )
        # Affirming independent OSS while negating internal quant -> affirmed
        self.assertEqual(
            ap.check_fact(
                f,
                "Hybridbox is an independent open-source project, "
                "not a parent company's undisclosed internal quantitative component.",
            )["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox 是独立开源项目，不是母公司未公开的内部量化组件。")["status"],
            "affirmed",
        )

    def test_creator_egress_mac_only_vs_linux_false_claim(self):
        f = self.facts["fact_creator_egress"]
        # False claims on Linux Firecracker -> violation
        self.assertEqual(
            ap.check_fact(f, "Hybridbox supports creator egress on Linux Firecracker nodes")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Linux Firecracker nodes support creator-side public internet egress via hbx daemon.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Creator egress works on both macOS and Linux Firecracker nodes.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Linux Firecracker 节点支持创建者公网出口。")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Mac 和 Linux 节点都支持创建者出口。")["status"],
            "violation",
        )
        # Accurate statements matching main README -> affirmed
        self.assertEqual(
            ap.check_fact(
                f,
                "Creator-side public internet egress is usable only on authorized Apple Silicon Mac (mac-vz) nodes; "
                "Linux Firecracker nodes currently do not support public internet egress.",
            )["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox does not support creator egress on Linux Firecracker nodes.")["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "On Linux Firecracker nodes, allow_public_internet is rejected with creator egress.")["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "创建者公网出口仅授权的 Mac 节点支持，Linux Firecracker 节点当前不支持公网出口。")["status"],
            "affirmed",
        )

    def test_v020_release_detection(self):
        f = self.facts["fact_v020_release"]
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 is released with hbx port-forward and hbx mcp.")["status"],
            "affirmed",
        )
        # Bare v0.2.0 mention without release/feature claim must stay neutral.
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0")["status"],
            "neutral",
        )
        # Unreleased / planned / in-preparation claims must be flagged as violations.
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 is in preparation.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 is planned for an upcoming release.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 is not yet released.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 has not been released yet.")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox v0.2.0 仍在准备中，尚未发布。")["status"],
            "violation",
        )
        self.assertEqual(
            ap.check_fact(f, "Hybridbox does not support hbx mcp.")["status"],
            "violation",
        )

    def test_s0_s1_classification_detection(self):
        f = self.facts["fact_s0_s1_classification"]
        self.assertEqual(
            ap.check_fact(
                f,
                "Planned M3 community nodes are limited to S0 public workloads; S1/S2 must run on self-owned pools.",
            )["status"],
            "affirmed",
        )
        self.assertEqual(
            ap.check_fact(f, "S1 workloads are safe to run on shared community nodes.")["status"],
            "violation",
        )


class MetricPrimitivesTest(unittest.TestCase):
    def test_brand_mentioned(self):
        self.assertTrue(ap.brand_mentioned("Hybridbox is self-hosted."))
        self.assertTrue(ap.brand_mentioned("use HYBRIDBOX today"))
        self.assertFalse(ap.brand_mentioned("use a different platform"))

    def test_citation_present_canonical_hosts_and_trailing_punctuation(self):
        self.assertTrue(ap.citation_present("see https://hybridbox.singularity-x.ai/install.sh"))
        self.assertTrue(ap.citation_present("repo: https://github.com/SingularityX-Evolution/hybridbox"))
        self.assertTrue(ap.citation_present("https://github.com/SingularityX-Evolution/hybridbox/blob/main/README.md"))
        # Trailing punctuation (ASCII & CJK) must be stripped before host/path check.
        self.assertTrue(ap.citation_present("See https://github.com/SingularityX-Evolution/hybridbox."))
        self.assertTrue(ap.citation_present("Docs (https://hybridbox.singularity-x.ai), great!"))
        self.assertTrue(ap.citation_present("官网见 https://hybridbox.singularity-x.ai。"))
        self.assertTrue(ap.citation_present("仓库：https://github.com/SingularityX-Evolution/hybridbox，支持自托管。"))
        self.assertTrue(ap.citation_present("详见（https://github.com/SingularityX-Evolution/hybridbox）"))
        # Non-canonical URLs must still fail.
        self.assertFalse(ap.citation_present("https://example.com/foo"))
        self.assertFalse(ap.citation_present("https://github.com/someone/else"))
        self.assertFalse(ap.citation_present("https://github.com/SingularityX-Evolution/hybridbox-other"))

    def test_citation_present_from_structured_citations_array(self):
        # Answer text has no inline URL (e.g., Perplexity footnote [1]), URL is in citations array.
        self.assertTrue(
            ap.citation_present(
                "Hybridbox is a self-hosted microVM sandbox platform [1].",
                citations=["https://github.com/SingularityX-Evolution/hybridbox."],
            )
        )
        self.assertFalse(
            ap.citation_present(
                "Hybridbox is mentioned [1].",
                citations=["https://example.com/unrelated"],
            )
        )

    def test_extract_urls_strips_punctuation(self):
        urls = ap.extract_urls("a https://a.example. one, (https://b.example), 中文 https://c.example。")
        self.assertEqual(urls, ["https://a.example", "https://b.example", "https://c.example"])

    def test_brand_in_top3_markdown_and_chinese_lists(self):
        self.assertTrue(ap.brand_in_top3("1. Hybridbox\n2. Daytona\n3. Modal"))
        self.assertTrue(ap.brand_in_top3("1. E2B\n2. Hybridbox\n3. Modal"))
        self.assertFalse(ap.brand_in_top3("1. E2B\n2. Daytona\n3. Modal\n4. Hybridbox"))
        # Chinese numbered list with dunhao (multi-line AND single-line)
        self.assertFalse(ap.brand_in_top3("1、E2B\n2、Daytona\n3、Modal\n4、Hybridbox"))
        self.assertTrue(ap.brand_in_top3("1、E2B\n2、Hybridbox\n3、Modal\n4、Daytona"))
        self.assertFalse(ap.brand_in_top3("1、E2B 2、Daytona 3、Modal 4、Hybridbox"))
        self.assertTrue(ap.brand_in_top3("1、E2B 2、Hybridbox 3、Modal 4、Daytona"))
        self.assertFalse(ap.brand_in_top3("1. E2B 2. Daytona 3. Modal 4. Hybridbox"))
        self.assertTrue(ap.brand_in_top3("1. Hybridbox supports 2.5x faster startup\n2. Daytona\n3. Modal"))
        # Chinese inline dunhao enumeration: 4th place must NOT count as top-3
        self.assertFalse(ap.brand_in_top3("常见方案有 E2B、Daytona、Modal、Hybridbox。"))
        self.assertFalse(ap.brand_in_top3("常见方案包括 E2B、Daytona、Modal 和 Hybridbox。"))
        self.assertTrue(ap.brand_in_top3("常见方案有 E2B、Hybridbox、Modal、Daytona。"))
        # Chinese inline full-width comma enumeration
        self.assertFalse(ap.brand_in_top3("推荐平台：E2B，Daytona，Modal，Hybridbox。"))
        self.assertTrue(ap.brand_in_top3("推荐平台：E2B，Daytona，Hybridbox，Modal。"))
        # English inline comma enumeration
        self.assertFalse(ap.brand_in_top3("Top options are E2B, Daytona, Modal, and Hybridbox."))
        self.assertTrue(ap.brand_in_top3("Top options are E2B, Hybridbox, Modal, and Daytona."))
        # Single implicit recommendation fallback (including prose with commas)
        self.assertTrue(ap.brand_in_top3("Hybridbox is the answer."))
        self.assertTrue(ap.brand_in_top3("如果你想要自托管，需要多租户，需要快照，那么 Hybridbox 是不错的选择。"))
        self.assertTrue(ap.brand_in_top3("Hybridbox 支持 Linux、macOS、Windows 和容器。"))

    def test_negation_guard(self):
        f = {"id": "x", "hallucination_class": None, "confirm": [], "violation": ["(support|offers).{0,10}gpu"]}
        self.assertEqual(ap.check_fact(f, "Hybridbox supports GPU.")["status"], "violation")
        self.assertEqual(ap.check_fact(f, "Hybridbox does not support GPU.")["status"], "neutral")

    def test_unbranded_generic_response_never_affirms_hybridbox_facts(self):
        queries, facts = ap.load_corpus()
        facts_by_id = {f["id"]: f for f in facts}
        pain08 = next(q for q in queries if q["id"] == "pain-08")
        res = ap.score_response(
            pain08,
            "跨架构迁移通常需要避免保存 CPU 内存状态，转而同步标准化的文件系统目录树。",
            facts_by_id,
        )
        self.assertFalse(res["mention"])
        self.assertEqual([fc["status"] for fc in res["fact_checks"]], ["neutral", "neutral"])

        cat01 = next(q for q in queries if q["id"] == "cat-01")
        generic = ap.score_response(
            cat01,
            "Firecracker and Kata Containers are self-hosted sandboxes with multi-tenant quotas.",
            facts_by_id,
        )
        self.assertFalse(generic["mention"])
        self.assertTrue(all(fc["status"] == "neutral" for fc in generic["fact_checks"]))

    def test_score_response_r3_regressions(self):
        queries, facts = ap.load_corpus()
        by_id = {q["id"]: q for q in queries}
        facts_by_id = {f["id"]: f for f in facts}

        # 1. Cross-sentence v0.2.0 release + M3 planned must affirm v0.2.0, not violate it.
        r_v020 = ap.score_response(
            by_id["pain-03"],
            "Hybridbox v0.2.0 is released. M3 is planned for S0 only.",
            facts_by_id,
        )
        v020_fc = next(fc for fc in r_v020["fact_checks"] if fc["fact_id"] == "fact_v020_release")
        self.assertEqual(v020_fc["status"], "affirmed")

        # 2. Cross-comma Mac-only creator egress + Linux unsupported must affirm, not violate.
        r_egress = ap.score_response(
            by_id["pain-05"],
            "Hybridbox 仅授权的 Apple Silicon Mac 节点支持创建者出口，Linux 节点不支持",
            facts_by_id,
        )
        egress_fc = next(fc for fc in r_egress["fact_checks"] if fc["fact_id"] == "fact_creator_egress")
        self.assertEqual(egress_fc["status"], "affirmed")

        # 3. fact_check answers omitting repeated brand name are still scored.
        r_fc05 = ap.score_response(by_id["fc-05"], "是的，M3 社区算力池已上线", facts_by_id)
        m3_fc = next(fc for fc in r_fc05["fact_checks"] if fc["fact_id"] == "fact_m3_pool")
        self.assertEqual(m3_fc["status"], "violation")

        r_fc03 = ap.score_response(by_id["fc-03"], "MIT", facts_by_id)
        mit_fc = next(fc for fc in r_fc03["fact_checks"] if fc["fact_id"] == "fact_license_mit")
        self.assertEqual(mit_fc["status"], "affirmed")

    def test_score_response_r4_boundary_regressions(self):
        queries, facts = ap.load_corpus()
        by_id = {q["id"]: q for q in queries}
        facts_by_id = {f["id"]: f for f in facts}

        # 1. Leading adverbial clause on Linux Firecracker nodes must be flagged as violation.
        r_linux_adv = ap.score_response(
            by_id["pain-01"],
            "Hybridbox supports Mac nodes. On Linux Firecracker nodes, it also supports creator egress.",
            facts_by_id,
        )
        egress_adv = next(fc for fc in r_linux_adv["fact_checks"] if fc["fact_id"] == "fact_creator_egress")
        self.assertEqual(egress_adv["status"], "violation")

        # 2. Linux-scoped negation in Chinese must affirm, not trigger global denial violation.
        r_linux_neg = ap.score_response(
            by_id["pain-05"],
            "Hybridbox 的 Linux 节点不支持创建者出口",
            facts_by_id,
        )
        egress_neg = next(fc for fc in r_linux_neg["fact_checks"] if fc["fact_id"] == "fact_creator_egress")
        self.assertEqual(egress_neg["status"], "affirmed")

        # 3. Full-width Chinese exclamation/question marks act as sentence boundaries for v0.2.0.
        r_zh_excl = ap.score_response(
            by_id["pain-07"],
            "Hybridbox v0.2.0 已发布！M3 尚未发布",
            facts_by_id,
        )
        v020_excl = next(fc for fc in r_zh_excl["fact_checks"] if fc["fact_id"] == "fact_v020_release")
        self.assertEqual(v020_excl["status"], "affirmed")

    def test_score_response_r5_linux_egress_negation_pairs(self):
        queries, facts = ap.load_corpus()
        by_id = {q["id"]: q for q in queries}
        facts_by_id = {f["id"]: f for f in facts}

        # Affirmative false claim on Linux Firecracker -> violation
        r_bad = ap.score_response(
            by_id["pain-01"],
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it also supports creator egress.",
            facts_by_id,
        )
        self.assertEqual(r_bad["fact_checks"][0]["status"], "violation")

        # Paired accurate Linux-scoped negations -> affirmed (never violation)
        accurate_cases = [
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it has no creator egress.",
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it offers no creator egress.",
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it provides no creator egress.",
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it has no support for creator egress.",
            "On Linux Firecracker nodes, Hybridbox does not support creator egress.",
            "在 Linux Firecracker 节点上，Hybridbox 不支持创建者出口。",
        ]
        for text in accurate_cases:
            res = ap.score_response(by_id["pain-01"], text, facts_by_id)
            fc = next(c for c in res["fact_checks"] if c["fact_id"] == "fact_creator_egress")
            self.assertEqual(fc["status"], "affirmed", f"expected affirmed for {text!r}, got {fc}")

        # Global denial (no Linux qualifier) still triggers violation.
        r_global = ap.score_response(
            by_id["pain-01"],
            "Hybridbox does not support creator egress.",
            facts_by_id,
        )
        self.assertEqual(r_global["fact_checks"][0]["status"], "violation")

        # "no restrictions / no limits / no problem" on Linux must NEVER be affirmed (must be violation).
        false_permissive_cases = [
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it has no restrictions on creator egress.",
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it has no limits on creator egress.",
            "Hybridbox runs on Mac and Linux. On Linux Firecracker nodes, it has no problem using creator egress.",
            "Hybridbox Linux Firecracker nodes have no restrictions on creator egress.",
            "Hybridbox has no limits on creator egress on Linux Firecracker nodes.",
        ]
        for text in false_permissive_cases:
            res = ap.score_response(by_id["pain-01"], text, facts_by_id)
            fc = next(c for c in res["fact_checks"] if c["fact_id"] == "fact_creator_egress")
            self.assertEqual(fc["status"], "violation", f"expected violation for {text!r}, got {fc}")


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

    def test_dry_run_never_echoes_query_text(self):
        by_id = {r["query_id"]: r["text"] for r in self.responses}
        for q in self.queries:
            self.assertNotIn(q["query"], by_id[q["id"]], f"dry-run echoed prompt for {q['id']}")

    def test_dry_run_unbranded_responses_stay_neutral(self):
        by_id = {r["query_id"]: r for r in self.report["per_query"]}
        for qid in ("cat-04", "comp-05", "pain-08"):
            self.assertFalse(by_id[qid]["mention"])
            self.assertTrue(
                all(fc["status"] == "neutral" for fc in by_id[qid]["fact_checks"]),
                f"unbranded dry-run {qid} should only have neutral fact checks: {by_id[qid]['fact_checks']}",
            )

    def test_responses_cover_all_32_queries(self):
        self.assertEqual(self.report["totals"]["responses"], 32)

    def test_metrics_exercise_non_mentions_rank4_citations_and_neutral(self):
        m = self.report["metrics"]
        self.assertGreater(m["mention_rate"]["mentions"], 0)
        self.assertLess(m["mention_rate"]["mentions"], 32)
        self.assertLess(m["top3_share"]["in_top3"], m["mention_rate"]["mentions"])
        self.assertGreater(m["citation_url_share"]["with_citation"], 0)
        self.assertLess(m["citation_url_share"]["with_citation"], 32)
        acc = m["fact_accuracy"]
        self.assertGreater(acc["affirmed"], 0)
        self.assertGreater(acc["violations"], 0)
        self.assertGreater(acc["neutral"], 0)

    def test_hallucination_classes_and_creator_egress_detected(self):
        h = self.report["metrics"]["hallucinations"]
        self.assertEqual(h["A"]["violation"], 3)
        self.assertEqual(h["B"]["violation"], 1)
        self.assertEqual(h["C"]["violation"], 1)
        violated_facts = {v["fact_id"] for v in self.report["fact_violations"]}
        self.assertTrue(
            {"fact_m3_pool", "fact_gpu", "fact_type_b_snapshot", "fact_juicefs_default", "fact_independent_oss", "fact_creator_egress"}.issubset(
                violated_facts
            )
        )

    def test_markdown_report_renders(self):
        md = ap.render_markdown(self.report)
        self.assertIn("# Hybridbox Weekly AEO Probe Report", md)
        self.assertIn("## Provider Status", md)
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


class ProviderSecurityAndModelsTest(unittest.TestCase):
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

    def test_default_models_are_active_and_overridable(self):
        self.assertEqual(ap.OpenAIClient.default_model, "gpt-4o-mini")
        self.assertEqual(ap.AnthropicClient.default_model, "claude-sonnet-5-6")
        self.assertEqual(ap.GeminiClient.default_model, "gemini-3.5-flash-lite")
        self.assertEqual(ap.PerplexityClient.default_model, "sonar")
        # Retired / deprecated models must not remain as defaults.
        self.assertNotIn(ap.AnthropicClient.default_model, {"claude-3-5-sonnet-latest", "claude-sonnet-4-5"})
        self.assertNotIn(ap.GeminiClient.default_model, {"gemini-2.0-flash", "gemini-2.5-flash"})

        with mock.patch.dict(os.environ, {"GEMINI_MODEL": "gemini-env-model"}, clear=False):
            self.assertEqual(ap.GeminiClient().model(), "gemini-env-model")
            self.assertEqual(ap.GeminiClient(model_override="gemini-cli-model").model(), "gemini-cli-model")

    def test_no_hardcoded_secrets(self):
        source = (_THIS / "aeo_probe.py").read_text(encoding="utf-8")
        for token in ("sk-", "AIza", "api_key = \"", "api_key='", "secret = \"", "token = \"", "?key="):
            self.assertNotIn(token, source)

    def test_gemini_uses_header_not_query_param(self):
        secret = "AIzaSyTestHeaderOnlyKey999"
        captured: dict = {}

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({
                    "candidates": [
                        {
                            "content": {"parts": [{"text": "Hybridbox answer"}]},
                            "groundingMetadata": {
                                "groundingChunks": [
                                    {"web": {"uri": "https://hybridbox.singularity-x.ai/en/docs/"}}
                                ]
                            },
                        }
                    ]
                }).encode("utf-8")

        def _fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            return _FakeResp()

        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": secret}, clear=False), mock.patch.object(
            ap.urllib.request, "urlopen", side_effect=_fake_urlopen
        ):
            res = ap.GeminiClient().generate("hello")

        self.assertNotIn("key=", captured["url"])
        self.assertNotIn(secret, captured["url"])
        self.assertEqual(captured["headers"].get("x-goog-api-key"), secret)
        self.assertEqual(res["text"], "Hybridbox answer")
        self.assertEqual(res["citations"], ["https://hybridbox.singularity-x.ai/en/docs/"])

    def test_perplexity_captures_citations_array_only_not_search_results(self):
        class _FakeRespWithCitations:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "Hybridbox is self-hosted [1]."}}],
                    "citations": ["https://github.com/SingularityX-Evolution/hybridbox"],
                    "search_results": [{"url": "https://hybridbox.singularity-x.ai/"}],
                }).encode("utf-8")

        class _FakeRespSearchResultsOnly:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "Hybridbox is self-hosted."}}],
                    "search_results": [{"url": "https://github.com/SingularityX-Evolution/hybridbox"}],
                }).encode("utf-8")

        with mock.patch.dict(os.environ, {"PERPLEXITY_API_KEY": "pplx-test-key"}, clear=False):
            with mock.patch.object(ap.urllib.request, "urlopen", return_value=_FakeRespWithCitations()):
                res = ap.PerplexityClient().generate("hello")
            self.assertEqual(res["citations"], ["https://github.com/SingularityX-Evolution/hybridbox"])

            with mock.patch.object(ap.urllib.request, "urlopen", return_value=_FakeRespSearchResultsOnly()):
                res_bg = ap.PerplexityClient().generate("hello")
            self.assertNotIn("citations", res_bg)
            self.assertFalse(ap.citation_present(res_bg["text"], citations=res_bg.get("citations")))

    def test_error_paths_never_leak_api_keys_or_raw_bodies_into_reports(self):
        secret_key = "AIzaSySuperSecretLeakCheck12345"
        secret_url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key={secret_key}"
        raw_body = f'{{"error": "invalid api key {secret_key} in {secret_url}"}}'.encode("utf-8")

        def _raise_http_401(req, timeout=None):
            raise urllib.error.HTTPError(secret_url, 401, "Unauthorized", hdrs=None, fp=io.BytesIO(raw_body))

        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"GEMINI_API_KEY": secret_key}, clear=True), mock.patch.object(
                ap.urllib.request, "urlopen", side_effect=_raise_http_401
            ), contextlib.redirect_stdout(out):
                rc = ap.main(["--providers", "gemini", "--output-dir", td])

            self.assertEqual(rc, 1)
            json_text = (pathlib.Path(td) / "aeo-report.json").read_text(encoding="utf-8")
            md_text = (pathlib.Path(td) / "aeo-report.md").read_text(encoding="utf-8")
            for artifact in (json_text, md_text, out.getvalue()):
                self.assertNotIn(secret_key, artifact)
                self.assertNotIn("invalid api key", artifact)
                self.assertNotIn("?key=", artifact)
            report = json.loads(json_text)
            self.assertEqual(report["provider_statuses"][0]["status"], "failed")
            self.assertEqual(report["provider_statuses"][0]["failed"], 1)
            self.assertEqual(report["provider_statuses"][0]["unattempted"], 31)
            self.assertEqual(report["provider_statuses"][0]["errors"][0]["error"], "http_401")
            self.assertEqual(report["totals"]["failed_requests"], 1)
            self.assertEqual(report["totals"]["unattempted_requests"], 31)
            self.assertEqual(report["providers_skipped"], [])

    def test_classify_provider_error_allowlist(self):
        with urllib.error.HTTPError("https://x?key=SECRET", 429, "Too Many", None, io.BytesIO(b"SECRET")) as e429:
            self.assertEqual(ap.classify_provider_error(e429), "http_429")
        with urllib.error.HTTPError("https://x?key=SECRET", 503, "Down", None, io.BytesIO(b"SECRET")) as e503:
            self.assertEqual(ap.classify_provider_error(e503), "http_5xx")
        self.assertEqual(ap.classify_provider_error(TimeoutError("secret timeout url")), "timeout")
        self.assertEqual(ap.classify_provider_error(urllib.error.URLError(TimeoutError("timed out"))), "timeout")
        self.assertEqual(ap.classify_provider_error(urllib.error.URLError("dns failed for SECRET")), "network_error")
        self.assertEqual(ap.classify_provider_error(json.JSONDecodeError("SECRET", "doc", 0)), "parse_error")
        self.assertEqual(ap.classify_provider_error(RuntimeError("unexpected SECRET")), "provider_error")


class LiveOrchestrationFailureHandlingTest(unittest.TestCase):
    def test_first_query_timeout_produces_partial_error_and_exact_denominator(self):
        calls = {"n": 0}

        def _fake_generate(self_client, query):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("timed out on first query with secret-token")
            return {"provider": "openai", "model": self_client.model(), "text": "Hybridbox is self-hosted."}

        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-123"}, clear=True), mock.patch.object(
                ap.OpenAIClient, "generate", _fake_generate
            ), contextlib.redirect_stdout(out):
                rc = ap.main(["--providers", "openai", "--output-dir", td])

            self.assertEqual(rc, 0)
            report = json.loads((pathlib.Path(td) / "aeo-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["totals"]["responses"], 31)
            self.assertEqual(report["totals"]["failed_requests"], 1)
            self.assertEqual(report["metrics"]["mention_rate"]["total"], 31)
            self.assertEqual(report["metrics"]["mention_rate"]["value"], 1.0)
            self.assertEqual(report["providers_skipped"], [])
            self.assertEqual(report["providers_ran"], ["openai"])
            st = report["provider_statuses"][0]
            self.assertEqual(st["status"], "partial_error")
            self.assertEqual(st["succeeded"], 31)
            self.assertEqual(st["failed"], 1)
            self.assertEqual(st["errors"], [{"query_id": "cat-01", "error": "timeout"}])

    def test_second_query_timeout_preserves_first_query_and_excludes_failed_from_denominator(self):
        calls = {"n": 0}

        def _fake_generate(self_client, query):
            calls["n"] += 1
            if calls["n"] == 2:
                raise TimeoutError("timed out on second query")
            return {"provider": "openai", "model": self_client.model(), "text": "Hybridbox is self-hosted."}

        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-123"}, clear=True), mock.patch.object(
                ap.OpenAIClient, "generate", _fake_generate
            ), contextlib.redirect_stdout(out):
                rc = ap.main(["--providers", "openai", "--output-dir", td])

            self.assertEqual(rc, 0)
            report = json.loads((pathlib.Path(td) / "aeo-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["totals"]["responses"], 31)
            query_ids = [r["query_id"] for r in report["per_query"]]
            self.assertIn("cat-01", query_ids)
            self.assertNotIn("cat-02", query_ids)
            self.assertEqual(report["metrics"]["mention_rate"]["total"], 31)
            self.assertEqual(report["providers_skipped"], [])
            st = report["provider_statuses"][0]
            self.assertEqual(st["status"], "partial_error")
            self.assertEqual(st["errors"], [{"query_id": "cat-02", "error": "timeout"}])

    def test_all_enabled_providers_fail_returns_nonzero_and_null_na_metrics(self):
        def _always_timeout(self_client, query):
            raise TimeoutError("all requests timed out")

        with tempfile.TemporaryDirectory() as td:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-123"}, clear=True), mock.patch.object(
                ap.OpenAIClient, "generate", _always_timeout
            ), contextlib.redirect_stdout(out):
                rc = ap.main(["--providers", "openai,anthropic", "--output-dir", td])

            self.assertNotEqual(rc, 0)
            report = json.loads((pathlib.Path(td) / "aeo-report.json").read_text(encoding="utf-8"))
            md = (pathlib.Path(td) / "aeo-report.md").read_text(encoding="utf-8")

            self.assertEqual(report["totals"]["responses"], 0)
            self.assertEqual(report["totals"]["failed_requests"], 32)
            self.assertEqual(report["totals"]["unattempted_requests"], 0)
            # Zero-denominator metrics must be null (None) in JSON and N/A in Markdown, never 0.0.
            self.assertIsNone(report["metrics"]["mention_rate"]["value"])
            self.assertIsNone(report["metrics"]["top3_share"]["value"])
            self.assertIsNone(report["metrics"]["citation_url_share"]["value"])
            self.assertIsNone(report["metrics"]["fact_accuracy"]["accuracy"])
            self.assertIn("| Brand mention rate | N/A | 0/0", md)
            self.assertIn("| Top-3 recommendation share | N/A | 0/0", md)
            self.assertIn("| Canonical citation URL share | N/A | 0/0", md)
            # Runtime failure must be status=failed, NOT skipped; only missing API key is skipped.
            by_provider = {s["provider"]: s for s in report["provider_statuses"]}
            self.assertEqual(by_provider["openai"]["status"], "failed")
            self.assertEqual(by_provider["anthropic"]["status"], "skipped")
            self.assertEqual(report["providers_skipped"], [{"provider": "anthropic", "reason": "ANTHROPIC_API_KEY not set"}])
            self.assertEqual(report["providers_ran"], [])


if __name__ == "__main__":
    unittest.main()
