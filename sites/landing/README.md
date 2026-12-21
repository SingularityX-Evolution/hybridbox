# Hybridbox gateway landing page

The console bridge serves `dist/` at the gateway root. The console and login page share `/brand.css` and `/favicon.svg`. Keep the asset lists in [the console bridge](../../scripts/console.py), [the gateway](../../internal/websso/server.go) and [the login fixture](../login/tests/browser.cjs) in sync.

Preview from the repository root with `python3 -m http.server 4173 --bind 127.0.0.1 --directory sites/landing/dist`. Login requires the configured gateway.

With Playwright and Chromium available, run these in another terminal.

~~~sh
node sites/landing/tests/browser.cjs
node sites/landing/tests/motion.cjs
node sites/login/tests/browser.cjs
~~~

Set `PLAYWRIGHT_MODULE` or `CHROME_PATH` for a custom installation. Run `python3 sites/landing/scripts/package.py` to generate an offline preview and ZIP.
