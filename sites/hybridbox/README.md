# Hybridbox product site

This bilingual static site illustrates sandbox workflows with local sample data. The [gateway landing page](../landing/README.md) provides the separate login and console entry point.

Serve `dist/` from the repository root with `python3 -m http.server 4174 --bind 127.0.0.1 --directory sites/hybridbox/dist`. To test with Playwright and Chromium, run these commands in a second terminal.

~~~sh
node sites/hybridbox/tests/browser.cjs
node sites/hybridbox/tests/i18n.cjs
node sites/hybridbox/tests/motion.cjs
python3 sites/hybridbox/scripts/package.py
~~~

Set `PREVIEW_URL`, `PLAYWRIGHT_MODULE` and `CHROME_PATH` as needed. The canonical origin `https://hybridbox.example.com/` is a placeholder. Update the HTML, robots file, sitemap and browser assertion together when choosing a production origin.
