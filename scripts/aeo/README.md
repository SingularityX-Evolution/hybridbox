# Hybridbox Weekly AEO Probe (`scripts/aeo/`)

Weekly automated AEO (AI Engine Optimization) evaluation for Hybridbox. The
suite fires 32 high-intent queries at provider LLMs, scores the answers for
brand visibility and factual accuracy against a 20-entry fact ledger, and
emits a JSON + Markdown weekly report. It is **pure Python 3 standard library**
(no third-party dependencies, no keys hardcoded anywhere).

## Files

| File | Purpose |
| :--- | :--- |
| `queries.json` | 32 queries, exactly 4 groups × 8 (`category`, `competitor`, `pain_point`, `fact_check`), covering English + Chinese and referencing all 20 ledger facts. |
| `fact_ledger.json` | 20 authoritative facts calibrated to `main` and released `v0.2.0` (`hbx port-forward`, `hbx mcp`), with `expected` truth status and regex rules for three hallucination classes. |
| `aeo_probe.py` | Probe runner: loads and validates the corpus, queries providers over HTTPS with header-based auth and sanitized error codes, scores answers, renders JSON + Markdown. |
| `test_aeo_probe.py` | `unittest` suite covering corpus coverage, credential safety, hallucination detection, URL/citation/top-3 scoring, partial/full failure handling, and `--dry-run`. |
| `README.md` | This file. |

## Weekly run

```sh
# Real provider run (requires API keys in the environment, see below)
python3 scripts/aeo/aeo_probe.py \
  --providers openai,anthropic,gemini,perplexity \
  --output-dir reports/aeo

# Override specific provider models from the CLI (takes precedence over env vars)
python3 scripts/aeo/aeo_probe.py \
  --providers anthropic,gemini \
  --model anthropic=claude-sonnet-5-6 \
  --model gemini=gemini-3.5-flash-lite \
  --output-dir reports/aeo

# Zero-cost CI / smoke verification (deterministic fixtures, no network, no keys)
python3 scripts/aeo/aeo_probe.py --dry-run --output-dir reports/aeo

# Unit tests
python3 -m unittest discover -s scripts/aeo -v
```

Run `--dry-run` anywhere (including CI) to validate the full scoring and
report pipeline without cost. The dry-run fixtures do not echo query prompts
and deliberately exercise affirmative hits, neutral answers, non-mentions,
rank-4 misses, trailing-punctuation URLs, structured citations, and
hallucinations across all three classes (`A`, `B`, `C`).

## Environment variables & security

Keys are read **only** from the environment; nothing is hardcoded. All
providers send credentials via HTTP request headers (including Gemini via
`x-goog-api-key`, never in URL query parameters). Provider failures are mapped
to an allowlisted safe error summary (`http_401`, `http_429`, `http_5xx`,
`timeout`, `network_error`, `parse_error`, `provider_error`) so raw response
bodies, URLs, and credentials never enter logs or reports.

| Provider | API key env | Model env (default) |
| :--- | :--- | :--- |
| `openai` | `OPENAI_API_KEY` | `OPENAI_MODEL` (`gpt-4o-mini`) |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_MODEL` (`claude-sonnet-5-6`) |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL` (`gemini-3.5-flash-lite`) |
| `perplexity` | `PERPLEXITY_API_KEY` | `PERPLEXITY_MODEL` (`sonar`) |

```sh
export OPENAI_API_KEY='...'
export ANTHROPIC_API_KEY='...'
# etc.
```

## Provider statuses & exit codes

Each requested provider is recorded in `provider_statuses` with one of four
explicit states:

- **`completed`** — all 32 queries succeeded.
- **`partial_error`** — some queries succeeded and some failed; successful
  answers are preserved and metric denominators count only successful answers.
- **`failed`** — 0 queries succeeded for an enabled provider (never disguised
  as `skipped`).
- **`skipped`** — only when the provider's API key env var is not configured.

When `total == 0`, ratios serialize as `null` in JSON and `N/A` in Markdown
(never `0.0`). If at least one provider is enabled and **all** enabled
providers produce 0 successful responses, `aeo_probe.py` writes the report and
exits with code `1`.

## Result interpretation

The report (JSON and Markdown) contains these metrics:

- **`mention_rate`** — fraction of successful answers that mention `Hybridbox`.
- **`top3_share`** — fraction of successful answers where Hybridbox appears
  among the first three list recommendations (Markdown bullets/numbered lists,
  inline numbered lists, and Chinese `、`/`，` or English `,` enumerations;
  single-answer prose counts as one implicit recommendation slot).
- **`citation_url_share`** — fraction of successful answers linking to
  `hybridbox.singularity-x.ai` or `github.com/SingularityX-Evolution/hybridbox`
  either inline (with trailing punctuation stripped) or in a provider's
  structured `citations` array.
- **`fact_accuracy`** — precision over *checked* fact instances (`affirmed /
  violations / neutral`).
- **`hallucinations`** — per-class (`A`, `B`, `C`) violation / affirmed /
  neutral counts, plus `fact_violations` detail.

### The three hallucination classes

| Class | Meaning (a violation scores `-1`) |
| :--- | :--- |
| `A` | Claiming the unlaunched **M3 community compute pool** (planned for `S0` public workloads only), **GPU sandboxes**, or **Type B memory snapshots** are available. |
| `B` | Mentioning stale **JuiceFS** as a default mandatory installed component (it is optional opt-in). |
| `C` | Denying Hybridbox is an independent open-source project or misclassifying it as a parent company's undisclosed internal quantitative component. |

### Detection model

Each fact lists `violation` regexes (checked first) and `confirm` regexes,
both with a clause-level negation guard so negated phrases (such as "not a
parent company's internal quantitative component" or "does not support GPU")
are never read as affirmative false claims, while explicit violations cannot
be masked by unrelated positive words elsewhere in the answer.
