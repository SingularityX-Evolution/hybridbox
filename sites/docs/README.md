# Hybridbox documentation site

Source of the bilingual documentation published at [hybridbox.singularity-x.ai/en/docs/](https://hybridbox.singularity-x.ai/en/docs/) and [/zh/docs/](https://hybridbox.singularity-x.ai/zh/docs/). Pages are static HTML that crawlers and agents can read without JavaScript, and every page has a Markdown twin at its path plus `.md`.

## Layout

| Path | Use |
| --- | --- |
| `content/en/`, `content/zh/` | Page sources: Markdown with `title` and `description` front matter, no JSX. Both languages use the same relative paths, which become `hreflang` pairs |
| `content/*/meta.json` | Navigation order and section titles |
| `scripts/build.mjs` | Zero-dependency generator: HTML pages, Markdown twins and the shared stylesheet |
| `scripts/check-content.mjs` | Checks front matter, navigation, translations, internal and repository links, the five canonical pages and the content rules |
| `scripts/rules.mjs` | Content rules shared with the published-site check (stale wording, placeholder domains, private names, benchmark targets written as results) |
| `static/docs.css` | Stylesheet, copied to `/docs-assets/docs.css` |

## Build and check

Node.js 22 or later; no `npm install` is needed.

```sh
cd sites/docs
npm run check:content   # sources, then a full site build in a temporary folder and its checks
npm run build           # documentation only, into sites/docs/out
npm run site            # the whole published site, into sites/landing/out
```

The published folder combines the landing page and these documents; see [the landing page README](../landing/README.md#static-site).

## Writing rules

- Check API pages against `internal/control` handlers and `internal/protocol` types, and CLI examples against `cmd/hbx`, on the same commit.
- Mark every capability as shipped or roadmap. M3 (community pool, `S0` only) and M4 (GPU passthrough, memory snapshots) are roadmap.
- Cite the [hardware archive](../../docs/benchmarks/v0.2-hardware/README.md) for measured results. Keep targets separate from observations and state sample counts, runtime and test date.
- Use placeholders such as `control.your-domain.internal`; never real tokens, start links or private hosts.
- Link pages as `/en/docs/<path>/` or `/zh/docs/<path>/`, always within the same language.
