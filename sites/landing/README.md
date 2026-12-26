# Hybridbox landing page

The gateway serves the files in `dist/` at its root. The page is static: no build step, no third-party runtime library, no API requests. Its demos simulate a sandbox in the browser. They never start machines or connect to a cluster.

## Files

Everything the page loads sits directly in `dist/`. Subfolders are not served.

| File | Use |
| --- | --- |
| `index.html` | The page, readable without JavaScript |
| `styles.css`, `app.js` | Styles and the entry module. `app.js` imports the other `.js` files |
| `still-<scene>-<state>.webp` | Pictures of the scenes for machines that cannot draw them fast enough |
| `*.woff2` | Subset fonts, with their licences in the `.txt` file beside them |
| `brand.css`, `favicon.svg` | Landing page icon and legacy shared brand stylesheet (the console and login page now use `sites/console/theme.css` and `sites/console/favicon.svg`) |
| `install.sh`, `install.ps1` | Installers for the static host. The gateway and the console bridge leave them out |

Links from other pages rely on the section ids in `index.html`. The console and the login page link to `/#start`.

## How it is served

[The gateway](../../internal/websso/server.go) lets anyone load the files in `landingAssets` and passes the request to [the console bridge](../../scripts/console.py), which reads the file named in `LANDING_ASSETS` and sets the content type and the policy header. Both lists hold exact names. Tests in `internal/websso/server_test.go` and `scripts/test_console.py` compare them with `dist/` and fail when a file is missing on either side.

To add a file, put it in `dist/`, then add its name to both lists. A new file type also needs an entry in `CONTENT_TYPES` in `scripts/console.py`. The console and sign-in pages load their shared `theme.css`, `prefs.js`, and `favicon.svg` from `sites/console/` instead of `sites/landing/dist/`.

The policy allows scripts, fonts and connections from the same origin only, and no inline scripts. Responses are not cached or compressed, so each visit downloads every file again. The page may load at most 900 KB before scrolling, and 1,600 KB for a visit that scrolls through the whole page on a machine that shows the pictures made in advance. `tests/demos.json` holds both limits (`budget_kb` and `scroll_budget_kb`).

The static hosting bundle (`hybridbox-site.zip`) also contains the two installers.

## Static site

`hybridbox.singularity-x.ai` is a static host (Cloudflare Pages). `scripts/site.mjs` builds everything it serves into one folder, `out/` by default (ignored by Git):

| Path | Content |
| --- | --- |
| `/` | The English page (canonical `/en/`); a saved or requested Chinese choice moves to `/zh/` |
| `/en/`, `/zh/` | One static page per language, built from `dist/index.html` and the `zh` words in `dist/words.js`, readable without JavaScript, with `canonical`, `hreflang`, Open Graph and JSON-LD |
| `/en/docs/`, `/zh/docs/` | The documentation from `sites/docs`, with a `.md` twin of every page |
| `/404.html` | A real not-found page, so unknown paths return 404 instead of the home page |
| `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt` | Plain files for crawlers and agents |
| `/_redirects`, `/_headers` | `/docs` and `/docs/*` move to `/en/docs/`; content types for the text files |
| everything in `dist/` | Unchanged, byte for byte, including `install.sh` and `install.ps1` |
| `/og-image.png` | The sharing picture, from `static/` |

On the static pages the language choices are links (`/en/` and `/zh/`); the gateway keeps its in-place switch. The gateway serves `dist/` only, so nothing here changes `landingAssets` or the console bridge.

~~~sh
node sites/landing/scripts/site.mjs                 # build into sites/landing/out
node sites/landing/scripts/site.mjs --check         # build into a temporary folder and validate it
python3 sites/landing/scripts/package.py --pages    # also write hybridbox-pages.zip of the whole folder
npx wrangler pages deploy sites/landing/out --project-name PROJECT --branch main
~~~

Deploy only after review and green CI. Cloudflare Pages keeps every deployment, so a rollback is a redeploy of an earlier one. `node sites/landing/tests/site.cjs` opens the built folder in a headless browser with and without JavaScript.

## Preview

From the repository root, start the page behind the real bridge handler, with its allowlist and headers.

~~~sh
python3 sites/landing/tests/serve.py 4173 < /dev/tty
~~~

Visit [the local page](http://127.0.0.1:4173/). Press Ctrl+D to stop it. Add `?lang=zh` for Chinese. The address wins over the saved choice, and English is the default. The static site publishes the two languages as separate pages instead; see below.

For one file to send or double-click, run the packager below and open `preview.html`.

## Verify

~~~sh
python3 -m unittest discover -s scripts -p 'test_*.py'
go test ./internal/websso
node sites/landing/tests/browser.cjs
~~~

The browser test needs Playwright. Set `PLAYWRIGHT_MODULE` for a custom module path, `BROWSER` to `firefox` or `webkit`, `CHROME_PATH` for a custom executable, and `ONLY=copy,demos` for some of its groups. It covers four widths in both languages, a sweep from 320 to 1920 px, the copy buttons, every demo by pointer, keyboard and touch, reduced motion, a browser without WebGL, the page without JavaScript and the packaged preview. It fails on browser errors, policy violations, external requests and horizontal overflow. Clipboard writes are stubbed.

`tests/demos.json` lists the steps of each demo. The page marks a demo with `data-demo` and `data-state`, its controls with `data-act` and its result with `data-result`.

## Package

Run `python3 sites/landing/scripts/package.py` to produce two ignored outputs in this directory.

- `preview.html` is the whole page in one file. The packager inlines styles, fonts and images and joins the modules into one script, which the content security policy pins by its SHA-256 digest.
- `hybridbox-site.zip` contains the unchanged files of `dist/`, including the installers. Use this bundle for static hosting.

The packager understands named imports from `./file.js`, `export` before a function, class or const, and `export { a, b as c }`. It stops with an error on other module syntax.

## Pictures

The scenes are drawn with WebGL 2. Where that is missing or too slow, the page shows one of 28 pictures made in advance, one for each state. Each loads only when its scene comes near or its state is reached. Add `?nogl` to the address to see them.

Make the pictures again after a change to geometry, colours, light or camera. The script uses the page's own code and needs Playwright with Chromium, with the same settings as the browser test.

~~~sh
node sites/landing/scripts/stills.cjs
node sites/landing/scripts/stills.cjs pool-waiting pool-taken
~~~

It writes the files into `dist/` and updates the `data-at` values in `index.html`, which place the names and lines on each picture. Give `--output DIR` to look at the result first. Without a graphics card a single picture can take a minute or more. A new state also needs an entry in `SCENES` in the script, an `<img data-still>` line in `index.html` and its file name in both lists.

## Fonts

Special Gothic Expanded One (`wide.woff2`), Special Gothic (`text.woff2`), Martian Mono (`mono.woff2`) and Noto Sans SC (`sc-400.woff2`, `sc-700.woff2`), all under the SIL Open Font License. The Chinese fonts hold only the characters that the page uses. After a change to the Chinese text, check them and subset them again. This needs Python with `fonttools` and `brotli`.

~~~sh
python3 sites/landing/scripts/fonts.py --check
npm install --no-save --prefix /tmp/fonts @fontsource/special-gothic-expanded-one @fontsource-variable/special-gothic \
  @fontsource-variable/martian-mono @fontsource/noto-sans-sc
python3 sites/landing/scripts/fonts.py --packages /tmp/fonts/node_modules
~~~
