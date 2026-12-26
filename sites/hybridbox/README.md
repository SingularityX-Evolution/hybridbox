# Hybridbox product site

This bilingual static site illustrates sandbox workflows with local sample data. The [gateway landing page](../landing/README.md) provides the separate login and console entry point.

Serve `dist/` from the repository root with `python3 -m http.server 4174 --bind 127.0.0.1 --directory sites/hybridbox/dist`. To test with Playwright and Chromium, run these commands in a second terminal.

~~~sh
node sites/hybridbox/tests/browser.cjs
node sites/hybridbox/tests/i18n.cjs
node sites/hybridbox/tests/motion.cjs
python3 sites/hybridbox/scripts/package.py
~~~

Set `PREVIEW_URL`, `PLAYWRIGHT_MODULE` and `CHROME_PATH` as needed.

This is a legacy illustration and is not deployed. It carries `noindex` and points its canonical link at the published site, [hybridbox.singularity-x.ai/en/](https://hybridbox.singularity-x.ai/en/), which is built from `sites/landing` and `sites/docs` (see [the landing page README](../landing/README.md#static-site)). It has no robots file or sitemap of its own.
