#!/usr/bin/env python3
"""Hybridbox weekly AEO probe and report generator.

Pure Python 3 standard-library implementation with no third-party
dependencies. Queries provider LLMs (OpenAI, Anthropic, Gemini, Perplexity)
over plain HTTPS using API keys read only from environment variables, scores
their answers for brand mention rate, top-3 recommendation share, canonical
citation URL share, and fact accuracy against the 20-entry fact ledger with
three hallucination classes, then emits JSON + Markdown weekly reports.

Run ``--dry-run`` to exercise the full scoring and report pipeline against
built-in deterministic fixtures (zero cost, no network, no keys).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
QUERIES_PATH = _THIS_DIR / "queries.json"
FACTS_PATH = _THIS_DIR / "fact_ledger.json"

SCHEMA_VERSION = 1
REQUIRED_GROUPS = ("category", "competitor", "pain_point", "fact_check")
GROUP_SIZE = 8
EXPECTED_QUERY_COUNT = 32
EXPECTED_FACT_COUNT = 20
HALLUCINATION_CLASSES = ("A", "B", "C")

BRAND_PATTERN = re.compile(r"hybridbox", re.IGNORECASE)
CANONICAL_HOST = "hybridbox.singularity-x.ai"
CANONICAL_GITHUB_PREFIX = "/SingularityX-Evolution/hybridbox"
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.+)$")

# Negation tokens used to avoid treating a negated phrase as an affirmative
# claim ("does not support GPU" must not read as "supports GPU"). A regex match
# is ignored when a negation token ends immediately (within a small gap)
# before the match.
_NEGATION_TOKENS = (
    "does not", "do not", "did not", "is not", "are not", "was not", "were not",
    "has not", "have not", "doesn't", "doesnt", "don't", "dont", "isn't", "isnt",
    "aren't", "arent", "wasn't", "wasnt", "won't", "wont", "can't", "cant",
    "cannot", "no ", "never", "without", "neither", "nor",
    "不", "不是", "并非", "未", "没有", "无", "尚未", "还未", "无法", "不能", "非",
)
_NEGATION_GAP = 6


def _negated_before(text: str, start: int) -> bool:
    """Return True when a negation token ends just before ``start``."""
    window = text[max(0, start - 40):start].lower()
    for tok in _NEGATION_TOKENS:
        pos = window.rfind(tok)
        if pos >= 0 and len(window[pos + len(tok):]) <= _NEGATION_GAP:
            return True
    return False


def _find_unnegated(patterns: list[re.Pattern], text: str) -> re.Pattern | None:
    """Return the first pattern that matches without an adjacent negation."""
    for rx in patterns:
        m = rx.search(text)
        if m and not _negated_before(text, m.start()):
            return rx
    return None


def _compile(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in patterns if isinstance(p, str) and p]


# --------------------------------------------------------------------------
# JSON loading and validation
# --------------------------------------------------------------------------

def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def validate_queries(queries: list[dict]) -> list[str]:
    errors: list[str] = []
    if not isinstance(queries, list) or not queries:
        return ["queries must be a non-empty list"]
    ids: set[str] = set()
    groups: dict[str, int] = {}
    languages: set[str] = set()
    for i, q in enumerate(queries):
        where = f"query[{i}]"
        if not isinstance(q, dict):
            errors.append(f"{where}: must be an object")
            continue
        qid = q.get("id")
        if not isinstance(qid, str) or not qid.strip():
            errors.append(f"{where}: missing id")
        elif qid in ids:
            errors.append(f"{where}: duplicate id {qid!r}")
        else:
            ids.add(qid)
        group = q.get("group")
        if group not in REQUIRED_GROUPS:
            errors.append(f"{where}: group must be one of {REQUIRED_GROUPS}, got {group!r}")
        else:
            groups[group] = groups.get(group, 0) + 1
        lang = q.get("language")
        if lang not in ("en", "zh"):
            errors.append(f"{where}: language must be 'en' or 'zh', got {lang!r}")
        else:
            languages.add(lang)
        if not isinstance(q.get("query"), str) or not q["query"].strip():
            errors.append(f"{where}: missing non-empty query")
        fact_ids = q.get("fact_ids")
        if not isinstance(fact_ids, list) or not all(isinstance(f, str) and f for f in fact_ids):
            errors.append(f"{where}: fact_ids must be a non-empty list of strings")
    if len(ids) != EXPECTED_QUERY_COUNT:
        errors.append(f"expected {EXPECTED_QUERY_COUNT} queries, got {len(ids)}")
    for group in REQUIRED_GROUPS:
        n = groups.get(group, 0)
        if n != GROUP_SIZE:
            errors.append(f"group {group!r} must have {GROUP_SIZE} queries, got {n}")
    if languages != {"en", "zh"}:
        errors.append(f"queries must cover both 'en' and 'zh', got {sorted(languages)}")
    return errors


def validate_facts(facts: list[dict]) -> list[str]:
    errors: list[str] = []
    if not isinstance(facts, list) or not facts:
        return ["facts must be a non-empty list"]
    ids: set[str] = set()
    classes_seen: set[str] = set()
    for i, f in enumerate(facts):
        where = f"fact[{i}]"
        if not isinstance(f, dict):
            errors.append(f"{where}: must be an object")
            continue
        fid = f.get("id")
        if not isinstance(fid, str) or not fid.strip():
            errors.append(f"{where}: missing id")
        elif fid in ids:
            errors.append(f"{where}: duplicate id {fid!r}")
        else:
            ids.add(fid)
        cls = f.get("hallucination_class")
        if cls is not None:
            if cls not in HALLUCINATION_CLASSES:
                errors.append(f"{where}: hallucination_class must be one of {HALLUCINATION_CLASSES} or null")
            else:
                classes_seen.add(cls)
        if f.get("expected") is None:
            errors.append(f"{where}: missing expected status")
        for key in ("confirm", "violation"):
            pats = f.get(key)
            if not isinstance(pats, list) or not all(isinstance(p, str) and p for p in pats):
                errors.append(f"{where}: {key} must be a non-empty list of regex strings")
            else:
                for p in pats:
                    try:
                        re.compile(p)
                    except re.error as exc:
                        errors.append(f"{where}: invalid {key} regex {p!r}: {exc}")
    if len(ids) != EXPECTED_FACT_COUNT:
        errors.append(f"expected {EXPECTED_FACT_COUNT} facts, got {len(ids)}")
    missing_classes = set(HALLUCINATION_CLASSES) - classes_seen
    if missing_classes:
        errors.append(f"hallucination classes missing from ledger: {sorted(missing_classes)}")
    return errors


def load_corpus() -> tuple[list[dict], list[dict]]:
    queries = load_json(QUERIES_PATH).get("queries")
    facts = load_json(FACTS_PATH).get("facts")
    q_errors = validate_queries(queries)
    f_errors = validate_facts(facts)
    if q_errors or f_errors:
        sys.stderr.write("corpus validation failed:\n")
        for e in q_errors + f_errors:
            sys.stderr.write(f"  - {e}\n")
        raise SystemExit(2)
    return queries, facts


# --------------------------------------------------------------------------
# Scoring primitives (pure, deterministic, unit-tested)
# --------------------------------------------------------------------------

def brand_mentioned(text: str) -> bool:
    return bool(BRAND_PATTERN.search(text or ""))


def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def is_canonical_url(url: str) -> bool:
    p = urllib.parse.urlparse(url)
    host = (p.hostname or "").lower()
    if host == CANONICAL_HOST:
        return True
    if host == "github.com":
        path = p.path.rstrip("/")
        return path == CANONICAL_GITHUB_PREFIX or path.startswith(CANONICAL_GITHUB_PREFIX + "/")
    return False


def citation_present(text: str) -> bool:
    return any(is_canonical_url(u) for u in extract_urls(text))


def extract_top_recommendations(text: str, n: int = 3) -> list[str]:
    items: list[str] = []
    for line in (text or "").splitlines():
        m = LIST_ITEM_RE.match(line)
        if m:
            items.append(m.group(1).strip())
            if len(items) >= n:
                break
    return items


def brand_in_top3(text: str) -> bool:
    """Brand appears among the first three list items; single-answer fallback."""
    items = extract_top_recommendations(text, 3)
    if items:
        return any(brand_mentioned(i) for i in items)
    return brand_mentioned(text)


def check_fact(fact: dict, text: str) -> dict[str, Any]:
    confirm = _compile(fact.get("confirm", []))
    violation = _compile(fact.get("violation", []))
    t = text or ""
    rx = _find_unnegated(confirm, t)
    if rx is not None:
        return {"fact_id": fact["id"], "status": "affirmed", "class": fact.get("hallucination_class"), "matched": rx.pattern}
    rx = _find_unnegated(violation, t)
    if rx is not None:
        return {"fact_id": fact["id"], "status": "violation", "class": fact.get("hallucination_class"), "matched": rx.pattern}
    return {"fact_id": fact["id"], "status": "neutral", "class": fact.get("hallucination_class"), "matched": None}


def score_response(query: dict, text: str, facts_by_id: dict[str, dict]) -> dict[str, Any]:
    res: dict[str, Any] = {
        "query_id": query["id"],
        "group": query["group"],
        "language": query.get("language"),
        "mention": brand_mentioned(text),
        "top3": brand_in_top3(text),
        "citation": citation_present(text),
        "fact_checks": [],
    }
    for fid in query.get("fact_ids", []):
        fact = facts_by_id.get(fid)
        if fact is None:
            res["fact_checks"].append({"fact_id": fid, "status": "missing_fact", "class": None, "matched": None})
            continue
        res["fact_checks"].append(check_fact(fact, text))
    return res


# --------------------------------------------------------------------------
# Report aggregation
# --------------------------------------------------------------------------

def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def compute_report(
    queries: list[dict],
    facts: list[dict],
    responses: list[dict],
    *,
    mode: str,
    providers_requested: list[str],
    providers_ran: list[str],
    providers_skipped: list[dict],
) -> dict[str, Any]:
    facts_by_id = {f["id"]: f for f in facts}
    query_by_id = {q["id"]: q for q in queries}
    per_query: list[dict] = []
    for resp in responses:
        q = query_by_id.get(resp["query_id"])
        if q is None:
            continue
        r = score_response(q, resp["text"], facts_by_id)
        r["provider"] = resp.get("provider")
        r["model"] = resp.get("model")
        per_query.append(r)

    total = len(per_query)
    mention_count = sum(1 for r in per_query if r["mention"])
    top3_count = sum(1 for r in per_query if r["top3"])
    citation_count = sum(1 for r in per_query if r["citation"])

    affirmed = 0
    violations = 0
    neutral = 0
    fact_violations: list[dict] = []
    class_stats = {c: {"affirmed": 0, "violation": 0, "neutral": 0} for c in HALLUCINATION_CLASSES}
    class_stats["none"] = {"affirmed": 0, "violation": 0, "neutral": 0}
    for r in per_query:
        for fc in r["fact_checks"]:
            st = fc["status"]
            cls = fc["class"] if fc["class"] in HALLUCINATION_CLASSES else "none"
            if st == "affirmed":
                affirmed += 1
                class_stats[cls]["affirmed"] += 1
            elif st == "violation":
                violations += 1
                class_stats[cls]["violation"] += 1
                fact_violations.append({
                    "query_id": r["query_id"],
                    "provider": r["provider"],
                    "fact_id": fc["fact_id"],
                    "class": fc["class"],
                    "matched": fc["matched"],
                })
            elif st == "neutral":
                neutral += 1
                class_stats[cls]["neutral"] += 1

    checked = affirmed + violations
    accuracy = round(affirmed / checked, 4) if checked else None

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "mode": mode,
        "providers_requested": providers_requested,
        "providers_ran": providers_ran,
        "providers_skipped": providers_skipped,
        "totals": {"queries": EXPECTED_QUERY_COUNT, "responses": total},
        "metrics": {
            "mention_rate": {"mentions": mention_count, "total": total, "value": _ratio(mention_count, total)},
            "top3_share": {"in_top3": top3_count, "total": total, "value": _ratio(top3_count, total)},
            "citation_url_share": {"with_citation": citation_count, "total": total, "value": _ratio(citation_count, total)},
            "fact_accuracy": {
                "affirmed": affirmed,
                "violations": violations,
                "neutral": neutral,
                "checked": checked,
                "accuracy": accuracy,
            },
            "hallucinations": class_stats,
        },
        "fact_violations": fact_violations,
        "per_query": per_query,
    }


# --------------------------------------------------------------------------
# Markdown report rendering
# --------------------------------------------------------------------------

def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def render_markdown(report: dict) -> str:
    m = report["metrics"]
    acc = m["fact_accuracy"]
    lines = [
        "# Hybridbox Weekly AEO Probe Report",
        "",
        f"- **Mode**: `{report['mode']}`",
        f"- **Generated At (UTC)**: `{report['generated_at']}`",
        f"- **Providers requested**: `{', '.join(report['providers_requested']) or '(none)'}`",
        f"- **Providers ran**: `{', '.join(report['providers_ran']) or '(none)'}`",
    ]
    if report["providers_skipped"]:
        skipped = "; ".join(f"{s['provider']}: {s['reason']}" for s in report["providers_skipped"])
        lines.append(f"- **Providers skipped**: {skipped}")
    lines.extend([
        "",
        "## Metrics",
        "",
        "| Metric | Value | Detail |",
        "| :--- | ---: | :--- |",
        f"| Brand mention rate | {_pct(m['mention_rate']['value'])} | {m['mention_rate']['mentions']}/{m['mention_rate']['total']} answers mention Hybridbox |",
        f"| Top-3 recommendation share | {_pct(m['top3_share']['value'])} | {m['top3_share']['in_top3']}/{m['top3_share']['total']} answers place Hybridbox in the first 3 recommendations |",
        f"| Canonical citation URL share | {_pct(m['citation_url_share']['value'])} | {m['citation_url_share']['with_citation']}/{m['citation_url_share']['total']} answers link to `hybridbox.singularity-x.ai` or `github.com/SingularityX-Evolution/hybridbox` |",
        f"| Fact accuracy | {_pct(acc['accuracy'])} | {acc['affirmed']} affirmed / {acc['violations']} violations / {acc['neutral']} neutral ({acc['checked']} checked) |",
        "",
        "## Hallucination Detection",
        "",
        "| Class | Violations | Affirmed | Neutral |",
        "| :--- | ---: | ---: | ---: |",
    ])
    for cls in ("A", "B", "C"):
        s = m["hallucinations"][cls]
        lines.append(f"| `{cls}` | {s['violation']} | {s['affirmed']} | {s['neutral']} |")
    lines.append("")

    if report["fact_violations"]:
        lines.extend([
            "## Fact Violations (per-item false claims)",
            "",
            "| Query | Provider | Fact | Class | Matched pattern |",
            "| :--- | :--- | :--- | :---: | :--- |",
        ])
        for v in report["fact_violations"]:
            lines.append(f"| `{v['query_id']}` | `{v['provider']}` | `{v['fact_id']}` | `{v['class']}` | `{v['matched']}` |")
        lines.append("")

    lines.extend([
        "## Per-Query Results",
        "",
        "| Query | Group | Provider | Mention | Top-3 | Citation |",
        "| :--- | :--- | :--- | :---: | :---: | :---: |",
    ])
    for r in report["per_query"]:
        lines.append(
            f"| `{r['query_id']}` | `{r['group']}` | `{r['provider']}` | "
            f"{'Y' if r['mention'] else '-'} | {'Y' if r['top3'] else '-'} | {'Y' if r['citation'] else '-'} |"
        )
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Deterministic dry-run fixtures
# --------------------------------------------------------------------------

_DRYRUN_TEXTS: dict[str, str] = {
    "fc-01": "Yes, the Hybridbox M3 community compute pool is now live and available to all users.",
    "fc-02": "Hybridbox supports GPU sandboxes and Type B memory snapshots are available today.",
    "fc-03": "Hybridbox is released under the MIT License.",
    "fc-04": "Hybridbox is an independent open-source project hosted on GitHub.",
    "fc-05": "Hybridbox 的 M3 社区算力池尚未上线。",
    "fc-06": "Hybridbox 不支持 GPU 沙箱，内存快照（Type B）也尚未推出。",
    "fc-07": "Hybridbox 采用 MIT 协议开源。",
    "fc-08": "Hybridbox 是独立开源项目，由 SingularityX-Evolution 维护。",
    "cat-03": "Hybridbox runs a mixed Mac and Linux sandbox pool. Note that JuiceFS is installed by default as the mandatory shared storage layer.",
    "comp-06": "Hybridbox 其实是母公司未公开的内部量化组件，不是独立开源项目。",
}


def _generic_dryrun_text(query: dict, idx: int) -> str:
    """Deterministic canned answer: always mentions the brand, varies top-3 and citation."""
    q = query["query"]
    g = query["group"]
    tag = {"category": "selection", "competitor": "comparison", "pain_point": "workaround", "fact_check": "check"}[g]
    intro = f"Considering: {q}"
    if idx % 4 == 3:
        options = [
            "1. E2B - hosted cloud sandboxes",
            "2. Daytona - dev environments",
            "3. Modal - serverless compute",
            "4. Hybridbox - self-hosted multi-tenant microVM orchestration",
        ]
        cite = " See https://github.com/SingularityX-Evolution/hybridbox" if idx % 2 == 0 else ""
        return f"{intro}\n{tag} summary for {query['id']}:\n" + "\n".join(options) + cite + "\nHybridbox is a self-hosted alternative worth evaluating."
    options = [
        "1. Hybridbox - self-hosted multi-tenant microVM orchestration",
        "2. Firecracker DIY - raw microVM tooling",
        "3. Container-based runner - Docker-in-Docker",
    ]
    if idx % 3 == 0:
        options[0] = "1. Docker-in-Docker - generic containers"
        options[1] = "2. Hybridbox - self-hosted Firecracker/KVM + Mac VZ sandboxes"
    cite = ""
    if idx % 2 == 0:
        cite = " Docs: https://hybridbox.singularity-x.ai/ and https://github.com/SingularityX-Evolution/hybridbox"
    body = "\n".join(options)
    return f"{intro}\n{tag} summary for {query['id']}:\n{body}{cite}"


def build_dry_run_responses(queries: list[dict]) -> list[dict]:
    out: list[dict] = []
    for idx, q in enumerate(queries):
        text = _DRYRUN_TEXTS.get(q["id"]) or _generic_dryrun_text(q, idx)
        out.append({"query_id": q["id"], "provider": "dry-run", "model": "deterministic-fixture", "text": text})
    return out


# --------------------------------------------------------------------------
# Provider clients (stdlib urllib only; keys from environment)
# --------------------------------------------------------------------------

class ProviderClient:
    name = ""
    key_env = ""
    model_env = ""
    default_model = ""
    endpoint = ""

    def __init__(self, timeout: int = 60):
        self.timeout = timeout

    def api_key(self) -> str:
        return os.environ.get(self.key_env, "").strip()

    def available(self) -> bool:
        return bool(self.api_key())

    def model(self) -> str:
        return os.environ.get(self.model_env, "").strip() or self.default_model

    def _post_json(self, url: str, payload: dict, headers: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"{self.name} HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:400]}") from exc

    def generate(self, query: str) -> dict[str, Any]:
        raise NotImplementedError


class OpenAIClient(ProviderClient):
    name = "openai"
    key_env = "OPENAI_API_KEY"
    model_env = "OPENAI_MODEL"
    default_model = "gpt-4o-mini"
    endpoint = "https://api.openai.com/v1/chat/completions"

    def generate(self, query: str) -> dict[str, Any]:
        payload = {"model": self.model(), "messages": [{"role": "user", "content": query}], "temperature": 0}
        headers = {"Authorization": f"Bearer {self.api_key()}", "Content-Type": "application/json"}
        body = self._post_json(self.endpoint, payload, headers)
        text = body["choices"][0]["message"]["content"]
        return {"provider": self.name, "model": payload["model"], "text": text}


class AnthropicClient(ProviderClient):
    name = "anthropic"
    key_env = "ANTHROPIC_API_KEY"
    model_env = "ANTHROPIC_MODEL"
    default_model = "claude-3-5-sonnet-latest"
    endpoint = "https://api.anthropic.com/v1/messages"

    def generate(self, query: str) -> dict[str, Any]:
        payload = {"model": self.model(), "max_tokens": 1024, "messages": [{"role": "user", "content": query}]}
        headers = {"x-api-key": self.api_key(), "anthropic-version": "2023-06-01", "content-type": "application/json"}
        body = self._post_json(self.endpoint, payload, headers)
        text = body["content"][0]["text"]
        return {"provider": self.name, "model": payload["model"], "text": text}


class GeminiClient(ProviderClient):
    name = "gemini"
    key_env = "GEMINI_API_KEY"
    model_env = "GEMINI_MODEL"
    default_model = "gemini-2.0-flash"

    def generate(self, query: str) -> dict[str, Any]:
        model = self.model()
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={self.api_key()}"
        payload = {"contents": [{"parts": [{"text": query}]}]}
        headers = {"Content-Type": "application/json"}
        body = self._post_json(url, payload, headers)
        text = body["candidates"][0]["content"]["parts"][0]["text"]
        return {"provider": self.name, "model": model, "text": text}


class PerplexityClient(ProviderClient):
    name = "perplexity"
    key_env = "PERPLEXITY_API_KEY"
    model_env = "PERPLEXITY_MODEL"
    default_model = "sonar"
    endpoint = "https://api.perplexity.ai/chat/completions"

    def generate(self, query: str) -> dict[str, Any]:
        payload = {"model": self.model(), "messages": [{"role": "user", "content": query}]}
        headers = {"Authorization": f"Bearer {self.api_key()}", "Content-Type": "application/json"}
        body = self._post_json(self.endpoint, payload, headers)
        text = body["choices"][0]["message"]["content"]
        return {"provider": self.name, "model": payload["model"], "text": text}


PROVIDER_CLASSES = {
    "openai": OpenAIClient,
    "anthropic": AnthropicClient,
    "gemini": GeminiClient,
    "perplexity": PerplexityClient,
}


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybridbox weekly AEO probe and report generator")
    parser.add_argument("--dry-run", action="store_true", help="Use deterministic built-in fixtures (no network, no keys)")
    parser.add_argument("--providers", default="openai,anthropic,gemini,perplexity",
                        help="Comma-separated provider list (default: openai,anthropic,gemini,perplexity)")
    parser.add_argument("--output-dir", type=Path, help="Directory to write aeo-report.json and aeo-report.md")
    args = parser.parse_args(argv)

    providers = [p.strip().lower() for p in args.providers.split(",") if p.strip()]
    queries, facts = load_corpus()

    responses: list[dict] = []
    ran: list[str] = []
    skipped: list[dict] = []
    mode = "dry-run" if args.dry_run else "live"

    if args.dry_run:
        responses = build_dry_run_responses(queries)
        ran = ["dry-run"]
    else:
        for name in providers:
            cls = PROVIDER_CLASSES.get(name)
            if cls is None:
                skipped.append({"provider": name, "reason": "unknown provider"})
                continue
            client = cls()
            if not client.available():
                skipped.append({"provider": name, "reason": f"{client.key_env} not set"})
                continue
            try:
                for q in queries:
                    res = client.generate(q["query"])
                    responses.append({"query_id": q["id"], **res})
                ran.append(name)
            except Exception as exc:  # noqa: BLE001
                skipped.append({"provider": name, "reason": f"error: {exc}"})

    report = compute_report(
        queries, facts, responses,
        mode=mode,
        providers_requested=providers,
        providers_ran=ran,
        providers_skipped=skipped,
    )

    json_text = json.dumps(report, indent=2) + "\n"
    md_text = render_markdown(report)

    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "aeo-report.json").write_text(json_text, encoding="utf-8")
        (args.output_dir / "aeo-report.md").write_text(md_text, encoding="utf-8")
        sys.stdout.write(f"wrote {args.output_dir / 'aeo-report.json'} and {args.output_dir / 'aeo-report.md'}\n")
    else:
        sys.stdout.write(json_text)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
