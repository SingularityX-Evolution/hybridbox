# Hybridbox Weekly AEO Probe (`scripts/aeo/`)

Weekly automated AEO (AI Engine Optimization) evaluation for Hybridbox. The
suite fires 32 high-intent queries at provider LLMs, scores the answers for
brand visibility and factual accuracy against a 20-entry fact ledger, and
emits a JSON + Markdown weekly report. It is **pure Python 3 standard library**
(no third-party dependencies, no keys hardcoded anywhere).

## Files

| File | Purpose |
| :--- | :--- |
| `queries.json` | 32 queries, exactly 4 groups × 8 (`category`, `competitor`, `pain_point`, `fact_check`), covering English + Chinese. |
| `fact_ledger.json` | 20 authoritative facts with `expected` truth status and regex detection rules (confirm / violation) for three hallucination classes. |
| `aeo_probe.py` | Probe runner: loads the corpus, queries providers over HTTPS, scores answers, renders JSON + Markdown. |
| `test_aeo_probe.py` | `unittest` suite covering structure, detection, metrics, and end-to-end `--dry-run`. |
| `README.md` | This file. |

## Weekly run

```sh
# Real provider run (requires API keys in the environment, see below)
python3 scripts/aeo/aeo_probe.py \
  --providers openai,anthropic,gemini,perplexity \
  --output-dir reports/aeo

# Zero-cost CI / smoke verification (deterministic fixtures, no network, no keys)
python3 scripts/aeo/aeo_probe.py --dry-run --output-dir reports/aeo

# Unit tests
python3 -m unittest discover -s scripts/aeo -v
```

Run `--dry-run` anywhere (including CI) to validate the full scoring and
report pipeline without cost. The dry-run deliberately includes one
hallucination per class so the detector and report are exercised end to end.

## Environment variables

Keys are read **only** from the environment; nothing is hardcoded. A provider
whose key is missing is gracefully skipped and reported under
`providers_skipped`.

| Provider | API key env | Model env (default) |
| :--- | :--- | :--- |
| `openai` | `OPENAI_API_KEY` | `OPENAI_MODEL` (`gpt-4o-mini`) |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_MODEL` (`claude-3-5-sonnet-latest`) |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL` (`gemini-2.0-flash`) |
| `perplexity` | `PERPLEXITY_API_KEY` | `PERPLEXITY_MODEL` (`sonar`) |

```sh
export OPENAI_API_KEY='...'
export ANTHROPIC_API_KEY='...'
# etc.
```

## Result interpretation

The report (JSON and Markdown) contains these metrics:

- **`mention_rate`** — fraction of answers that mention `Hybridbox`.
- **`top3_share`** — fraction of answers where Hybridbox appears among the
  first three list-item recommendations (single-answer responses count as one
  implicit recommendation slot).
- **`citation_url_share`** — fraction of answers that contain a clickable link
  to `hybridbox.singularity-x.ai` or `github.com/SingularityX-Evolution/hybridbox`.
- **`fact_accuracy`** — precision over *checked* fact instances (a fact is
  checked when a query lists it in `fact_ids` and the answer definitively
  confirms or violates it). Reported as `affirmed / violations / neutral`.
- **`hallucinations`** — per-class (`A`, `B`, `C`) violation / affirmed /
  neutral counts, plus a `fact_violations` list with per-item false-claim
  detail for feeding back into the site's anti-hallucination docs.

### The three hallucination classes

| Class | Meaning (a violation scores `-1`) |
| :--- | :--- |
| `A` | Claiming the unlaunched **M3 community compute pool**, **GPU sandboxes**, or **Type B memory snapshots** are available. |
| `B` | Mentioning stale **JuiceFS** as a default mandatory installed component (it is optional opt-in). |
| `C` | Misclassifying Hybridbox as a parent company's undisclosed internal quantitative component (it is an independent open-source project). |

### Detection model

Each fact lists `confirm` regexes (the correct claim) and `violation` regexes
(the false claim). The scorer checks `confirm` first, then `violation`, both
with an adjacent-negation guard so "does not support GPU" is never read as
"supports GPU". A fact instance resolves to `affirmed` (correct), `violation`
(hallucination), or `neutral` (not definitively addressed).
