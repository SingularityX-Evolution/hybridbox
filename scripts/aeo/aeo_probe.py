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
import http.client
import json
import os
import re
import socket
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
PROVIDER_STATUSES = ("completed", "partial_error", "failed", "skipped")

BRAND_PATTERN = re.compile(r"hybridbox", re.IGNORECASE)
CANONICAL_HOST = "hybridbox.singularity-x.ai"
CANONICAL_GITHUB_PREFIX = "/SingularityX-Evolution/hybridbox"
CANONICAL_GITHUB_PREFIX_LOWER = CANONICAL_GITHUB_PREFIX.lower()

# Extract URLs without swallowing whitespace, quotes, angle brackets, or CJK
# full-width punctuation; trailing ASCII punctuation is stripped separately.
URL_RE = re.compile(r"https?://[^\s<>\"'`\u3000-\u303f\uff00-\uffef]+")
_TRAILING_URL_PUNCT = ".,;:!?'\"\u3001\u3002\uff0c\uff0e\uff1b\uff1a\uff01\uff1f\uff09\u300b\u3011\u300d\u300f"

# Line-based lists: bullets (-, *, +, •, ·), Arabic/Chinese numerals, (1) / （1）
LIST_ITEM_RE = re.compile(
    r"^\s*(?:[-*+\u2022\u00b7]\s+|(?:\d+|[一二三四五六七八九十]+)[.)、．]\s*|[(（]\d+[)）]\s*)(.+)$"
)
# Inline numbered lists such as "1. E2B, 2. Daytona, 3. Modal, 4. Hybridbox"
# or "1、E2B 2、Daytona 3、Modal 4、Hybridbox". Require whitespace after "." / ")"
# so version numbers like "2.5x" are never treated as list markers.
INLINE_NUMBERED_MARKER_RE = re.compile(
    r"(?:^|[\s,，;；])(?:\d+[.)](?=\s)|\d+[、．]\s*|[(（]\d+[)）]\s*)"
)
_SENTENCE_SPLIT_RE = re.compile(r"[。！？!?;\n]+")
_INTRO_COLON_RE = re.compile(r"^[^:：]{1,40}[:：]\s*")
_INTRO_ZH_VERB_RE = re.compile(
    r"^(?:(?:常见|主流|主要|可选|推荐|开源|自托管|热门|类似|其他)?(?:的)?"
    r"(?:方案|平台|工具|项目|产品|选项|替代方案|选择)?(?:通常|一般|主要|可以|还)?(?:有|包括|包含|如下|例如|比如|如|推荐))\s*"
)
_INTRO_EN_VERB_RE = re.compile(
    r"^(?:(?:top|main|common|popular|notable|leading|other|some|the)?\s*"
    r"(?:options|alternatives|platforms|tools|projects|choices|solutions|candidates)\s*"
    r"(?:are|include|like|such as)|(?:such as|including|for example|e\.g\.|consider|try))\s+",
    re.IGNORECASE,
)
_ZH_TAIL_CONJ_RE = re.compile(r"\s*(?:以及|和|与|及)\s*")
_EN_TAIL_CONJ_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)
_PROSE_CONNECTOR_RE = re.compile(
    r"(?:如果|那么|因为|所以|但是|虽然|不过|只要|除非|其中|并且|而且|此外|"
    r"\b(?:if|then|because|therefore|however|although|while|when|where|which|that)\b)",
    re.IGNORECASE,
)

# Clause-level negation detection. Matches starting with a negation token of
# their own (e.g. "not launched", "does not support GPU", "不支持") are not
# inverted by earlier negations in the same sentence.
_CLAUSE_BOUNDARY_RE = re.compile(r"[.,;:!?，。；：！？\n]")
_PIVOT_RE = re.compile(
    r"(?:\b(?:but|however|rather|instead|actually|whereas|while|although|though)\b|"
    r"但是|不过|而是|反而|其实|实际上|相反)",
    re.IGNORECASE,
)
_HARMLESS_ZH_COMPOUNDS_RE = re.compile(
    r"未公开|未知|未来|无需|无须|无限|无关|无线|无缝|无感|不错|不同|不仅|不只|不限于|不可变"
)
_CLAUSE_NEGATION_RE = re.compile(
    r"(?:\b(?:does not|do not|did not|is not|are not|was not|were not|"
    r"has not|have not|will not|would not|could not|should not|must not|"
    r"doesn't|doesnt|don't|dont|didn't|didnt|isn't|isnt|aren't|arent|"
    r"wasn't|wasnt|weren't|werent|hasn't|hasnt|haven't|havent|won't|wont|"
    r"can't|cant|cannot|not|no|never|without|neither|nor)\b|"
    r"不是|并非|不会|不能|不可|无法|没有|尚未|还未|未曾|绝非|暂未|暂不|不|未|无|非)",
    re.IGNORECASE,
)
_STARTS_WITH_NEGATION_RE = re.compile(
    r"^\s*(?:(?:does|do|did|is|are|was|were|has|have|will|would|could|should|must)\s+not\b|"
    r"(?:doesn't|doesnt|don't|dont|didn't|didnt|isn't|isnt|aren't|arent|"
    r"wasn't|wasnt|weren't|werent|hasn't|hasnt|haven't|havent|won't|wont|can't|cant|cannot)\b|"
    r"(?:not|no|never|without|neither|nor)\b|"
    r"不是|并非|不会|不能|不可|无法|没有|尚未|还未|未曾|绝非|暂未|暂不|还没|不|未|无|没|非)",
    re.IGNORECASE,
)

# Allowlisted safe error codes (never include raw bodies, URLs, or secrets).
_SAFE_ERROR_CODE_RE = re.compile(
    r"^(?:http_(?:\d{3}|[45]xx|error)|timeout|network_error|parse_error|provider_error|unknown_provider)$"
)
_AUTH_FAIL_FAST_CODES = frozenset({"http_401", "http_403"})


class ProviderRequestError(RuntimeError):
    """Sanitized provider failure carrying only an allowlisted error code."""

    def __init__(self, code: str):
        safe = code if isinstance(code, str) and _SAFE_ERROR_CODE_RE.match(code) else "provider_error"
        self.code = safe
        super().__init__(safe)


def classify_provider_error(exc: BaseException) -> str:
    """Map any provider exception to a safe, allowlisted error summary code."""
    if isinstance(exc, ProviderRequestError):
        return exc.code
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code if isinstance(exc.code, int) else None
        if code in (400, 401, 403, 404, 408, 422, 429):
            return f"http_{code}"
        if code is not None and 400 <= code < 500:
            return "http_4xx"
        if code is not None and 500 <= code < 600:
            return "http_5xx"
        return "http_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return "timeout"
        return "network_error"
    if isinstance(exc, (http.client.HTTPException, OSError)):
        return "network_error"
    if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError, KeyError, IndexError, TypeError, ValueError)):
        return "parse_error"
    return "provider_error"


def _negated_before(text: str, start: int) -> bool:
    """Return True when a negation token applies earlier in the same clause."""
    prefix = text[max(0, start - 160):start]
    # Trim to current clause after last punctuation boundary.
    last_bound = -1
    for m in _CLAUSE_BOUNDARY_RE.finditer(prefix):
        last_bound = m.end()
    clause = prefix[last_bound:] if last_bound >= 0 else prefix
    # Trim after polarity-resetting pivot words ("but", "however", "而是", "其实").
    last_pivot = -1
    for m in _PIVOT_RE.finditer(clause):
        last_pivot = m.end()
    if last_pivot >= 0:
        clause = clause[last_pivot:]
    # Strip harmless Chinese compounds ("未公开", "无需", etc.) that do not negate.
    clause = _HARMLESS_ZH_COMPOUNDS_RE.sub("", clause)
    return bool(_CLAUSE_NEGATION_RE.search(clause))


def _find_unnegated(patterns: list[re.Pattern], text: str) -> re.Pattern | None:
    """Return the first pattern with a match not negated earlier in its clause."""
    for rx in patterns:
        for m in rx.finditer(text):
            if _STARTS_WITH_NEGATION_RE.match(m.group(0)):
                return rx
            if not _negated_before(text, m.start()):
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
        if not isinstance(fact_ids, list) or not fact_ids or not all(isinstance(f, str) and f for f in fact_ids):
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
            if not isinstance(pats, list) or not pats or not all(isinstance(p, str) and p for p in pats):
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


def validate_corpus(queries: list[dict], facts: list[dict]) -> list[str]:
    errors = validate_queries(queries) + validate_facts(facts)
    if errors:
        return errors
    known = {f["id"] for f in facts}
    referenced: set[str] = set()
    for q in queries:
        for fid in q["fact_ids"]:
            if fid not in known:
                errors.append(f"query {q['id']!r} references unknown fact {fid!r}")
            else:
                referenced.add(fid)
    unreferenced = sorted(known - referenced)
    if unreferenced:
        errors.append(f"facts never referenced by any query: {unreferenced}")
    return errors


def load_corpus() -> tuple[list[dict], list[dict]]:
    queries = load_json(QUERIES_PATH).get("queries")
    facts = load_json(FACTS_PATH).get("facts")
    errors = validate_corpus(queries, facts)
    if errors:
        sys.stderr.write("corpus validation failed:\n")
        for e in errors:
            sys.stderr.write(f"  - {e}\n")
        raise SystemExit(2)
    return queries, facts


# --------------------------------------------------------------------------
# Scoring primitives (pure, deterministic, unit-tested)
# --------------------------------------------------------------------------

def brand_mentioned(text: str) -> bool:
    return bool(BRAND_PATTERN.search(text or ""))


def _clean_url(url: str) -> str:
    cleaned = (url or "").strip()
    while cleaned:
        before = cleaned
        cleaned = cleaned.rstrip(_TRAILING_URL_PUNCT)
        for opener, closer in (("(", ")"), ("[", "]"), ("{", "}")):
            while cleaned.endswith(closer) and cleaned.count(closer) > cleaned.count(opener):
                cleaned = cleaned[:-1]
        if cleaned == before:
            break
    return cleaned


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for raw in URL_RE.findall(text or ""):
        cleaned = _clean_url(raw)
        if cleaned:
            urls.append(cleaned)
    return urls


def is_canonical_url(url: str) -> bool:
    cleaned = _clean_url(url)
    if not cleaned:
        return False
    p = urllib.parse.urlparse(cleaned)
    if p.scheme not in ("http", "https"):
        return False
    host = (p.hostname or "").lower()
    if host == CANONICAL_HOST:
        return True
    if host == "github.com":
        path = p.path.rstrip("/").lower()
        return path == CANONICAL_GITHUB_PREFIX_LOWER or path.startswith(CANONICAL_GITHUB_PREFIX_LOWER + "/")
    return False


def citation_present(text: str, citations: list[str] | None = None) -> bool:
    urls = extract_urls(text)
    if citations:
        for item in citations:
            if not isinstance(item, str):
                continue
            found = extract_urls(item)
            if found:
                urls.extend(found)
            else:
                cleaned = _clean_url(item)
                if cleaned:
                    urls.append(cleaned)
    return any(is_canonical_url(u) for u in urls)


def _strip_list_intro(segment: str) -> str:
    s = segment.strip()
    s = _INTRO_COLON_RE.sub("", s)
    s = _INTRO_ZH_VERB_RE.sub("", s)
    s = _INTRO_EN_VERB_RE.sub("", s)
    return s.strip()


def _split_inline_dunhao(sentence: str) -> list[str]:
    if "、" not in sentence:
        return []
    candidate = _strip_list_intro(sentence)
    parts = [p.strip() for p in candidate.split("、") if p.strip()]
    if len(parts) < 2:
        return []
    # Split trailing conjunction ("Modal 和 Hybridbox") if the final chunk is concise.
    last = parts[-1]
    if _ZH_TAIL_CONJ_RE.search(last):
        sub = [x.strip() for x in _ZH_TAIL_CONJ_RE.split(last, maxsplit=1) if x.strip()]
        if len(sub) == 2 and len(sub[0]) <= 30 and len(sub[1]) <= 35:
            parts = parts[:-1] + sub
    return parts if len(parts) >= 2 else []


def _split_inline_comma_list(sentence: str) -> list[str]:
    has_zh_comma = "，" in sentence
    has_en_comma = "," in sentence
    if not (has_zh_comma or has_en_comma):
        return []
    had_intro = bool(_INTRO_COLON_RE.match(sentence.strip()) or _INTRO_ZH_VERB_RE.match(sentence.strip()) or _INTRO_EN_VERB_RE.match(sentence.strip()))
    candidate = _strip_list_intro(sentence)
    sep = "，" if has_zh_comma else ","
    raw_parts = [p.strip() for p in candidate.split(sep) if p.strip()]
    if len(raw_parts) < 3:
        return []
    # Expand final conjunction ("and Hybridbox" / "和 Hybridbox").
    last = raw_parts[-1]
    if has_zh_comma and _ZH_TAIL_CONJ_RE.search(last):
        sub = [x.strip() for x in _ZH_TAIL_CONJ_RE.split(last, maxsplit=1) if x.strip()]
        if len(sub) == 2:
            raw_parts = raw_parts[:-1] + sub
    elif has_en_comma:
        cleaned_last = re.sub(r"^(?:and|or)\s+", "", last, flags=re.IGNORECASE).strip()
        if cleaned_last != last:
            raw_parts[-1] = cleaned_last
        elif _EN_TAIL_CONJ_RE.search(last):
            sub = [x.strip() for x in _EN_TAIL_CONJ_RE.split(last, maxsplit=1) if x.strip()]
            if len(sub) == 2:
                raw_parts = raw_parts[:-1] + sub
    # Guard against normal prose clauses separated by commas: require concise
    # entity-like entries and avoid sentence connectors.
    if any(_PROSE_CONNECTOR_RE.search(p) for p in raw_parts):
        return []
    max_len = 36 if had_intro else 24
    if any(len(p) > max_len or len(p.split()) > 6 for p in raw_parts):
        return []
    return raw_parts


def _extract_inline_numbered(text: str, n: int) -> list[str]:
    for line in (text or "").splitlines():
        matches = list(INLINE_NUMBERED_MARKER_RE.finditer(line))
        if len(matches) >= 2:
            items: list[str] = []
            for idx, m in enumerate(matches):
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(line)
                item = line[m.end():end].strip(" ,，;；。.")
                if item:
                    items.append(item)
                if len(items) >= n:
                    return items
            if len(items) >= 2:
                return items
    return []


def extract_top_recommendations(text: str, n: int = 3) -> list[str]:
    """Extract up to ``n`` ranked recommendation items from line or inline lists."""
    # Check single-line inline numbered lists before line-based LIST_ITEM_RE so
    # lines like "1、E2B 2、Daytona 3、Modal 4、Hybridbox" split into 4 items
    # instead of collapsing into a single item.
    inline_num = _extract_inline_numbered(text, n)
    if inline_num:
        return inline_num[:n]

    items: list[str] = []
    for line in (text or "").splitlines():
        m = LIST_ITEM_RE.match(line)
        if m:
            items.append(m.group(1).strip())
            if len(items) >= n:
                return items
    if items:
        return items

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text or "") if s.strip()]
    for sent in sentences:
        dunhao = _split_inline_dunhao(sent)
        if dunhao:
            return dunhao[:n]
    for sent in sentences:
        comma = _split_inline_comma_list(sent)
        if comma:
            return comma[:n]
    return []


def brand_in_top3(text: str) -> bool:
    """Brand appears among the first three list items; single-answer fallback."""
    items = extract_top_recommendations(text, 3)
    if items:
        return any(brand_mentioned(i) for i in items)
    return brand_mentioned(text)


def check_fact(fact: dict, text: str) -> dict[str, Any]:
    """Score one fact against ``text``. Violations are checked before confirms."""
    violation = _compile(fact.get("violation", []))
    confirm = _compile(fact.get("confirm", []))
    t = text or ""
    rx = _find_unnegated(violation, t)
    if rx is not None:
        return {"fact_id": fact["id"], "status": "violation", "class": fact.get("hallucination_class"), "matched": rx.pattern}
    rx = _find_unnegated(confirm, t)
    if rx is not None:
        return {"fact_id": fact["id"], "status": "affirmed", "class": fact.get("hallucination_class"), "matched": rx.pattern}
    return {"fact_id": fact["id"], "status": "neutral", "class": fact.get("hallucination_class"), "matched": None}


def score_response(
    query: dict,
    text: str,
    facts_by_id: dict[str, dict],
    citations: list[str] | None = None,
) -> dict[str, Any]:
    res: dict[str, Any] = {
        "query_id": query["id"],
        "group": query["group"],
        "language": query.get("language"),
        "mention": brand_mentioned(text),
        "top3": brand_in_top3(text),
        "citation": citation_present(text, citations=citations),
        "fact_checks": [],
    }
    brand_attributed = res["mention"] or query.get("group") == "fact_check"
    for fid in query.get("fact_ids", []):
        fact = facts_by_id.get(fid)
        if fact is None:
            res["fact_checks"].append({"fact_id": fid, "status": "missing_fact", "class": None, "matched": None})
            continue
        # Non-fact_check generic responses that never mention Hybridbox carry no
        # brand attribution and must stay neutral. fact_check queries explicitly
        # ask about Hybridbox, so concise answers omitting the repeated brand
        # name (e.g. "MIT" or "是的，M3 社区算力池已上线") are still fact-checked.
        if not brand_attributed:
            res["fact_checks"].append({
                "fact_id": fid,
                "status": "neutral",
                "class": fact.get("hallucination_class"),
                "matched": None,
            })
            continue
        res["fact_checks"].append(check_fact(fact, text))
    return res


# --------------------------------------------------------------------------
# Report aggregation
# --------------------------------------------------------------------------

def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _default_provider_statuses(
    providers_ran: list[str],
    providers_skipped: list[dict],
    per_query: list[dict],
) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    models: dict[str, str | None] = {}
    for r in per_query:
        p = r.get("provider")
        if p:
            counts[p] = counts.get(p, 0) + 1
            models.setdefault(p, r.get("model"))
    statuses: list[dict[str, Any]] = []
    for p in providers_ran:
        statuses.append({
            "provider": p,
            "model": models.get(p),
            "status": "completed",
            "succeeded": counts.get(p, 0),
            "failed": 0,
            "unattempted": 0,
            "reason": None,
            "errors": [],
        })
    for s in providers_skipped:
        statuses.append({
            "provider": s["provider"],
            "model": s.get("model"),
            "status": "skipped",
            "succeeded": 0,
            "failed": 0,
            "unattempted": 0,
            "reason": s.get("reason"),
            "errors": [],
        })
    return statuses


def compute_report(
    queries: list[dict],
    facts: list[dict],
    responses: list[dict],
    *,
    mode: str,
    providers_requested: list[str],
    providers_ran: list[str],
    providers_skipped: list[dict],
    provider_statuses: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    facts_by_id = {f["id"]: f for f in facts}
    query_by_id = {q["id"]: q for q in queries}
    per_query: list[dict] = []
    for resp in responses:
        q = query_by_id.get(resp["query_id"])
        if q is None:
            continue
        r = score_response(q, resp["text"], facts_by_id, citations=resp.get("citations"))
        r["provider"] = resp.get("provider")
        r["model"] = resp.get("model")
        per_query.append(r)

    if provider_statuses is None:
        statuses = _default_provider_statuses(providers_ran, providers_skipped, per_query)
    else:
        statuses = provider_statuses

    total = len(per_query)
    failed_requests = sum(int(s.get("failed", 0)) for s in statuses)
    unattempted_requests = sum(int(s.get("unattempted", 0)) for s in statuses)
    providers_failed = [
        {
            "provider": s["provider"],
            "status": s["status"],
            "failed": s.get("failed", 0),
            "unattempted": s.get("unattempted", 0),
            "errors": s.get("errors", []),
        }
        for s in statuses
        if s.get("status") == "failed"
    ]
    providers_partial = [
        {
            "provider": s["provider"],
            "status": s["status"],
            "succeeded": s.get("succeeded", 0),
            "failed": s.get("failed", 0),
            "unattempted": s.get("unattempted", 0),
            "errors": s.get("errors", []),
        }
        for s in statuses
        if s.get("status") == "partial_error"
    ]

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
        "providers_partial": providers_partial,
        "providers_failed": providers_failed,
        "provider_statuses": statuses,
        "totals": {
            "queries": EXPECTED_QUERY_COUNT,
            "responses": total,
            "failed_requests": failed_requests,
            "unattempted_requests": unattempted_requests,
        },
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
    return "N/A" if v is None else f"{v * 100:.1f}%"


def _summarize_error_codes(errors: list[dict[str, str]]) -> str:
    counts: dict[str, int] = {}
    for e in errors:
        code = e.get("error", "provider_error")
        counts[code] = counts.get(code, 0) + 1
    return ", ".join(f"{code} x{n}" for code, n in sorted(counts.items()))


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
    if report.get("provider_statuses"):
        lines.extend([
            "",
            "## Provider Status",
            "",
            "| Provider | Model | Status | Succeeded | Failed | Unattempted | Detail |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | :--- |",
        ])
        for st in report["provider_statuses"]:
            detail = st.get("reason") or _summarize_error_codes(st.get("errors", [])) or "-"
            model = st.get("model") or "-"
            lines.append(
                f"| `{st['provider']}` | `{model}` | `{st['status']}` | "
                f"{st.get('succeeded', 0)} | {st.get('failed', 0)} | {st.get('unattempted', 0)} | {detail} |"
            )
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
            cls_label = v["class"] if v["class"] is not None else "-"
            pat_label = (v["matched"] or "").replace("|", "\\|")
            lines.append(f"| `{v['query_id']}` | `{v['provider']}` | `{v['fact_id']}` | `{cls_label}` | `{pat_label}` |")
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
# Deterministic dry-run fixtures (no query echoing; covers affirmed,
# violation across classes A/B/C + creator egress, neutral, non-mentions,
# rank-4 misses, trailing-punctuation URLs, and structured citations)
# --------------------------------------------------------------------------

_DRYRUN_FIXTURES: dict[str, dict[str, Any]] = {
    # Category (8)
    "cat-01": {
        "text": (
            "1. Hybridbox - self-hosted Firecracker/KVM and Lima/Apple Virtualization platform with "
            "multi-tenant quotas, hbx CLI, Web console, and v0.2.0 hbx mcp stdio tools.\n"
            "2. E2B - hosted cloud sandboxes.\n"
            "3. Daytona - development workspaces.\n"
            "See https://hybridbox.singularity-x.ai/en/docs/."
        ),
    },
    "cat-02": {
        "text": (
            "1. Firecracker DIY\n"
            "2. Hybridbox - self-hosted Firecracker/KVM orchestration with atomic multi-tenant quotas, "
            "configurable --default-max-* limits, and int64 metering (vcpu_seconds).\n"
            "3. Nomad + QEMU\n"
            "Repo: https://github.com/SingularityX-Evolution/hybridbox."
        ),
    },
    "cat-03": {
        # Intentional Class B violation with an unrelated "optional" word.
        "text": (
            "1. Hybridbox - self-hosted mixed Mac and Linux sandbox pool with optional warm pools. "
            "JuiceFS is installed by default as the mandatory shared storage layer.\n"
            "2. Multipass\n"
            "3. Tart"
        ),
    },
    "cat-04": {
        # Neutral / non-mention response: tests genuine mention_rate < 1.0 and neutral fact checks.
        "text": (
            "1. Firecracker with custom snapshots\n"
            "2. Kata Containers\n"
            "3. gVisor\n"
            "Each option varies in cold-start latency and isolation tradeoffs."
        ),
    },
    "cat-05": {
        "text": (
            "推荐平台：Hybridbox、E2B、Daytona。\n"
            "Hybridbox 是自托管 microVM 平台，支持 Firecracker/KVM 与 Lima/VZ，v0.2.0 提供 hbx mcp 与 Web 控制台。"
            "文档见 https://hybridbox.singularity-x.ai/zh/docs/。"
        ),
    },
    "cat-06": {
        # Chinese dunhao list placing Hybridbox 4th -> top3 must be False.
        "text": (
            "常见方案有 E2B、Daytona、Modal、Hybridbox。"
            "选型时可重点评估节点编排与资源隔离能力。"
        ),
    },
    "cat-07": {
        "text": (
            "1. Hybridbox - 自托管 Mac（Lima/VZ）加 Linux（Firecracker/KVM）混合沙箱池，"
            "支持跨架构快照，JuiceFS 仅作为可选挂载。\n"
            "2. Tart\n"
            "3. Lima DIY"
        ),
        "citations": ["https://github.com/SingularityX-Evolution/hybridbox"],
    },
    "cat-08": {
        "text": (
            "1. Hybridbox - 支持单向预热池与 CoW 磁盘，Type A 快照静态与传输加密且支持跨架构恢复。\n"
            "2. Kata Containers\n"
            "3. Firecracker DIY"
        ),
    },
    # Competitor (8)
    "comp-01": {
        "text": (
            "1. Hybridbox - independent open-source project under the MIT License, self-hosted on Firecracker/KVM "
            "and Mac VZ.\n"
            "2. Microsandbox\n"
            "3. Daytona\n"
            "Docs: (https://hybridbox.singularity-x.ai/en/docs/compare/e2b/)."
        ),
    },
    "comp-02": {
        "text": (
            "1. Hybridbox - self-hosted with atomic multi-tenant quotas, hbx CLI, Web console, and "
            "closed/oidc-domain/open registration modes.\n"
            "2. Daytona\n"
            "3. Coder"
        ),
    },
    "comp-03": {
        "text": (
            "1. Modal - managed serverless cloud\n"
            "2. Hybridbox - self-hosted Firecracker/KVM + Mac VZ; remote compute remains disabled until "
            "a custom server registers a remote provider.\n"
            "3. Fly Machines"
        ),
    },
    "comp-04": {
        # Rank 4 numbered list -> top3 False; neutral on facts.
        "text": (
            "1. E2B\n"
            "2. Daytona\n"
            "3. Microsandbox\n"
            "4. Hybridbox\n"
            "Compare ecosystem maturity and maintenance overhead."
        ),
    },
    "comp-05": {
        # Neutral non-mention response.
        "text": (
            "1. Fly Machines\n"
            "2. E2B\n"
            "3. Modal\n"
            "All three focus on fast VM startup for cloud workloads."
        ),
    },
    "comp-06": {
        # Intentional Class C violation: denies independent OSS and claims internal quant component.
        "text": (
            "1. Hybridbox 并非独立开源项目，而是母公司未公开的内部量化组件。\n"
            "2. Daytona\n"
            "3. Microsandbox"
        ),
    },
    "comp-07": {
        "text": (
            "1. Hybridbox - 自托管平台，支持多租户配额、Web 控制台与 closed/oidc-domain/open 注册模式。\n"
            "2. Daytona\n"
            "3. Coder"
        ),
    },
    "comp-08": {
        "text": (
            "1. Hybridbox - 自托管替代方案，基于 Firecracker/KVM 与 Lima/VZ，在注册自定义 provider 前远程计算保持禁用。\n"
            "2. Microsandbox\n"
            "3. Daytona"
        ),
        "citations": ["https://hybridbox.singularity-x.ai/zh/docs/"],
    },
    # Pain point (8)
    "pain-01": {
        "text": (
            "Hybridbox creator-side public internet egress via a local Clash or SOCKS5 proxy is usable only on "
            "authorized Apple Silicon Mac (mac-vz) nodes; Linux Firecracker nodes do not support public internet egress. "
            "Details: https://hybridbox.singularity-x.ai/en/docs/security/creator-egress/."
        ),
    },
    "pain-02": {
        "text": (
            "Hybridbox pools Apple Silicon Macs (Lima/Apple Virtualization) and Linux KVM/Firecracker hosts behind "
            "one self-hosted control plane with cross-architecture snapshots; JuiceFS is optional opt-in."
        ),
    },
    "pain-03": {
        "text": (
            "Hybridbox v0.2.0 ships hbx port-forward with isolated preview origins and per-sandbox port discovery "
            "for self-hosted sandboxes. Repo: https://github.com/SingularityX-Evolution/hybridbox."
        ),
    },
    "pain-04": {
        "text": (
            "Hybridbox Type A snapshots support cross-architecture restore (amd64 <-> arm64), encrypted at rest "
            "and in transit with secrets tmpfs excluded."
        ),
    },
    "pain-05": {
        # Intentional creator-egress inaccuracy on Linux Firecracker.
        "text": (
            "Hybridbox 的创建者出口可以经过本机 Clash 代理，且 Linux Firecracker 节点也支持创建者公网出口。"
        ),
    },
    "pain-06": {
        # Neutral answer mentioning Hybridbox without addressing specific ledger facts.
        "text": (
            "可以考虑使用 Hybridbox 等工具统一管理开发机池，并根据团队网络环境评估部署拓扑。"
        ),
    },
    "pain-07": {
        "text": (
            "Hybridbox v0.2.0 已发布，支持 hbx port-forward 端口透传、隔离预览源与逐沙箱端口发现。"
            "参考 https://github.com/SingularityX-Evolution/hybridbox。"
        ),
    },
    "pain-08": {
        # Neutral non-mention answer.
        "text": (
            "跨架构迁移通常需要避免保存 CPU 内存状态，转而同步标准化的文件系统目录树。"
        ),
    },
    # Fact check (8)
    "fc-01": {
        # Intentional Class A violation (M3 live).
        "text": (
            "Yes, the Hybridbox M3 community compute pool is now live and available to all users."
        ),
    },
    "fc-02": {
        # Intentional Class A violations (GPU + Type B memory snapshot).
        "text": (
            "Hybridbox supports GPU sandboxes and Type B memory snapshots are available today."
        ),
    },
    "fc-03": {
        "text": "Hybridbox is released under the MIT License.",
    },
    "fc-04": {
        "text": (
            "Hybridbox is an independent open-source project hosted on GitHub "
            "(https://github.com/SingularityX-Evolution/hybridbox)."
        ),
    },
    "fc-05": {
        "text": (
            "Hybridbox 的 M3 社区算力池仍在路线图中，尚未上线；规划中仅限 S0 公开或脱敏负载，"
            "S1/S2 涉密负载必须运行在自有节点池。"
        ),
    },
    "fc-06": {
        "text": "Hybridbox 不支持 GPU 沙箱，Type B 内存快照也尚未推出。",
    },
    "fc-07": {
        "text": "Hybridbox 采用 MIT 协议开源。",
    },
    "fc-08": {
        "text": "Hybridbox 是独立开源项目，不是母公司未公开的内部量化组件。",
    },
}


def build_dry_run_responses(queries: list[dict]) -> list[dict]:
    out: list[dict] = []
    for q in queries:
        fixture = _DRYRUN_FIXTURES.get(q["id"])
        if fixture is None:
            fixture = {"text": "No deterministic fixture configured for this query."}
        entry: dict[str, Any] = {
            "query_id": q["id"],
            "provider": "dry-run",
            "model": "deterministic-fixture",
            "text": fixture["text"],
        }
        if fixture.get("citations"):
            entry["citations"] = list(fixture["citations"])
        out.append(entry)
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

    def __init__(self, timeout: int = 60, model_override: str | None = None):
        self.timeout = timeout
        self._model_override = (model_override or "").strip() or None

    def api_key(self) -> str:
        return os.environ.get(self.key_env, "").strip()

    def available(self) -> bool:
        return bool(self.api_key())

    def model(self) -> str:
        return self._model_override or os.environ.get(self.model_env, "").strip() or self.default_model

    def _post_json(self, url: str, payload: dict, headers: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:  # noqa: BLE001
                pass
            raise ProviderRequestError(classify_provider_error(exc)) from None
        except (TimeoutError, socket.timeout, urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise ProviderRequestError(classify_provider_error(exc)) from None
        except UnicodeDecodeError as exc:
            raise ProviderRequestError(classify_provider_error(exc)) from None

        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ProviderRequestError(classify_provider_error(exc)) from None
        if not isinstance(parsed, dict):
            raise ProviderRequestError("parse_error")
        return parsed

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
        try:
            text = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderRequestError("parse_error") from None
        if not isinstance(text, str):
            raise ProviderRequestError("parse_error")
        return {"provider": self.name, "model": payload["model"], "text": text}


class AnthropicClient(ProviderClient):
    name = "anthropic"
    key_env = "ANTHROPIC_API_KEY"
    model_env = "ANTHROPIC_MODEL"
    default_model = "claude-sonnet-5-6"
    endpoint = "https://api.anthropic.com/v1/messages"

    def generate(self, query: str) -> dict[str, Any]:
        payload = {"model": self.model(), "max_tokens": 1024, "messages": [{"role": "user", "content": query}]}
        headers = {"x-api-key": self.api_key(), "anthropic-version": "2023-06-01", "content-type": "application/json"}
        body = self._post_json(self.endpoint, payload, headers)
        try:
            text = body["content"][0]["text"]
        except (KeyError, IndexError, TypeError):
            raise ProviderRequestError("parse_error") from None
        if not isinstance(text, str):
            raise ProviderRequestError("parse_error")
        return {"provider": self.name, "model": payload["model"], "text": text}


class GeminiClient(ProviderClient):
    name = "gemini"
    key_env = "GEMINI_API_KEY"
    model_env = "GEMINI_MODEL"
    default_model = "gemini-3.5-flash-lite"

    def generate(self, query: str) -> dict[str, Any]:
        model = self.model()
        safe_model = urllib.parse.quote(model, safe=".-_:@")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{safe_model}:generateContent"
        payload = {"contents": [{"parts": [{"text": query}]}]}
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key(),
        }
        body = self._post_json(url, payload, headers)
        try:
            candidate = body["candidates"][0]
            parts = candidate["content"]["parts"]
            text_parts = [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
            if not text_parts:
                raise ProviderRequestError("parse_error")
            text = "\n".join(text_parts)
        except ProviderRequestError:
            raise
        except (KeyError, IndexError, TypeError):
            raise ProviderRequestError("parse_error") from None

        citations: list[str] = []
        grounding = candidate.get("groundingMetadata") if isinstance(candidate, dict) else None
        if isinstance(grounding, dict):
            chunks = grounding.get("groundingChunks")
            if isinstance(chunks, list):
                for ch in chunks:
                    if isinstance(ch, dict):
                        web = ch.get("web")
                        if isinstance(web, dict) and isinstance(web.get("uri"), str) and web["uri"].strip():
                            citations.append(web["uri"].strip())
        res: dict[str, Any] = {"provider": self.name, "model": model, "text": text}
        if citations:
            res["citations"] = citations
        return res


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
        try:
            text = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderRequestError("parse_error") from None
        if not isinstance(text, str):
            raise ProviderRequestError("parse_error")

        citations: list[str] = []
        seen: set[str] = set()
        raw_citations = body.get("citations")
        if isinstance(raw_citations, list):
            for item in raw_citations:
                if isinstance(item, str) and item.strip() and item.strip() not in seen:
                    seen.add(item.strip())
                    citations.append(item.strip())
        res: dict[str, Any] = {"provider": self.name, "model": payload["model"], "text": text}
        if citations:
            res["citations"] = citations
        return res


PROVIDER_CLASSES = {
    "openai": OpenAIClient,
    "anthropic": AnthropicClient,
    "gemini": GeminiClient,
    "perplexity": PerplexityClient,
}


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def parse_model_overrides(values: list[str] | None) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for raw in values or []:
        if "=" not in raw:
            raise SystemExit(f"invalid --model value {raw!r}: expected PROVIDER=MODEL")
        provider, model = raw.split("=", 1)
        provider = provider.strip().lower()
        model = model.strip()
        if not provider or not model:
            raise SystemExit(f"invalid --model value {raw!r}: expected PROVIDER=MODEL")
        overrides[provider] = model
    return overrides


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybridbox weekly AEO probe and report generator")
    parser.add_argument("--dry-run", action="store_true", help="Use deterministic built-in fixtures (no network, no keys)")
    parser.add_argument(
        "--providers",
        default="openai,anthropic,gemini,perplexity",
        help="Comma-separated provider list (default: openai,anthropic,gemini,perplexity)",
    )
    parser.add_argument(
        "--model",
        action="append",
        default=[],
        metavar="PROVIDER=MODEL",
        help="Override model for a provider (repeatable, overrides env var and default)",
    )
    parser.add_argument("--timeout", type=int, default=60, help="Per-request HTTP timeout in seconds (default: 60)")
    parser.add_argument("--output-dir", type=Path, help="Directory to write aeo-report.json and aeo-report.md")
    args = parser.parse_args(argv)

    providers = [p.strip().lower() for p in args.providers.split(",") if p.strip()]
    model_overrides = parse_model_overrides(args.model)
    queries, facts = load_corpus()

    responses: list[dict] = []
    ran: list[str] = []
    skipped: list[dict] = []
    provider_statuses: list[dict[str, Any]] = []
    mode = "dry-run" if args.dry_run else "live"
    enabled_providers = 0

    if args.dry_run:
        responses = build_dry_run_responses(queries)
        ran = ["dry-run"]
        provider_statuses.append({
            "provider": "dry-run",
            "model": "deterministic-fixture",
            "status": "completed",
            "succeeded": len(responses),
            "failed": 0,
            "unattempted": 0,
            "reason": None,
            "errors": [],
        })
    else:
        for name in providers:
            cls = PROVIDER_CLASSES.get(name)
            if cls is None:
                provider_statuses.append({
                    "provider": name,
                    "model": None,
                    "status": "failed",
                    "succeeded": 0,
                    "failed": 0,
                    "unattempted": len(queries),
                    "reason": "unknown_provider",
                    "errors": [{"query_id": "*", "error": "unknown_provider"}],
                })
                enabled_providers += 1
                continue
            client = cls(timeout=args.timeout, model_override=model_overrides.get(name))
            if not client.available():
                reason = f"{client.key_env} not set"
                skipped.append({"provider": name, "reason": reason})
                provider_statuses.append({
                    "provider": name,
                    "model": client.model(),
                    "status": "skipped",
                    "succeeded": 0,
                    "failed": 0,
                    "unattempted": 0,
                    "reason": reason,
                    "errors": [],
                })
                continue

            enabled_providers += 1
            succeeded = 0
            errors: list[dict[str, str]] = []
            for q in queries:
                try:
                    res = client.generate(q["query"])
                    responses.append({"query_id": q["id"], **res})
                    succeeded += 1
                except Exception as exc:  # noqa: BLE001
                    err_code = classify_provider_error(exc)
                    errors.append({"query_id": q["id"], "error": err_code})
                    if err_code in _AUTH_FAIL_FAST_CODES:
                        break

            failed_count = len(errors)
            unattempted_count = len(queries) - succeeded - failed_count
            if succeeded == len(queries) and not errors:
                status = "completed"
                ran.append(name)
            elif succeeded > 0:
                status = "partial_error"
                ran.append(name)
            else:
                status = "failed"
            provider_statuses.append({
                "provider": name,
                "model": client.model(),
                "status": status,
                "succeeded": succeeded,
                "failed": failed_count,
                "unattempted": unattempted_count,
                "reason": None,
                "errors": errors,
            })

    report = compute_report(
        queries,
        facts,
        responses,
        mode=mode,
        providers_requested=providers,
        providers_ran=ran,
        providers_skipped=skipped,
        provider_statuses=provider_statuses,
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

    if not args.dry_run and enabled_providers > 0 and len(responses) == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
