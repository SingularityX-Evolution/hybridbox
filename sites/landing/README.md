# Hybridbox landing page

The gateway serves selected files from `dist/` at its root. This is a static site with no build step, third-party assets or API requests. The diagrams and controls simulate a sandbox lifecycle in the browser. They never start machines or connect to a cluster.

The console and login page also use `brand.css` and `favicon.svg`. Keep the asset lists in [the console bridge](../../scripts/console.py), [the gateway](../../internal/websso/server.go) and [the login fixture](../login/tests/browser.cjs) in sync.

The public static hosting bundle (`hybridbox-site.zip`) includes `dist/install.sh` and `dist/install.ps1` at its root. The OIDC gateway and console intentionally omit these installers from the asset allowlists in `internal/websso/server.go` and `scripts/console.py`.

## Preview

From the repository root, start a local server.

~~~sh
python3 -m http.server 4173 --bind 127.0.0.1 --directory sites/landing/dist
~~~

Visit [the local page](http://127.0.0.1:4173/). English and dark are the first-visit defaults. Try [Chinese in light mode](http://127.0.0.1:4173/?lang=zh&theme=light#security). URL preferences take precedence over saved preferences.

## Verify

With Playwright and Chromium available, run the landing-page checks against the isolated preview.

~~~sh
node sites/landing/tests/browser.cjs
~~~

Set `PREVIEW_URL` for a different loopback address, `PLAYWRIGHT_MODULE` for a custom module path or `CHROME_PATH` for a custom executable. The test also exports `verify(page, origin)` for an existing browser page. It exercises each demo, both languages and themes, reduced motion, copy fallbacks, keyboard navigation and the landscape menu. Clipboard writes are stubbed. The test checks browser errors, network responses and overflow.

The separate `node sites/landing/tests/motion.cjs` check covers the two retained landscape assets. The login fixture has its own checks under `sites/login/tests/`.

## Package

Run `python3 sites/landing/scripts/package.py` to produce two ignored outputs in this directory.

- `preview.html` is a standalone preview. Its content security policy pins the exact script by its SHA-256 digest.
- `hybridbox-site.zip` contains the original gateway files with same-origin asset references. Use this bundle for static hosting.
