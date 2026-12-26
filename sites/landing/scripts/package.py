"""Create a self-contained preview and a ZIP of the unchanged gateway files.

With --pages, also build the whole static site (landing pages in both languages,
the documentation, 404, robots, sitemap and llms files) with scripts/site.mjs and
ZIP that folder, subfolders included, as hybridbox-pages.zip.
"""

import argparse
import shutil
import subprocess
import tempfile
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
dist = root / "dist"

TYPES = {
    ".svg": "image/svg+xml", ".webp": "image/webp", ".avif": "image/avif", ".png": "image/png",
    ".woff2": "font/woff2", ".txt": "text/plain",
}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
          "font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'")
TAG = re.compile(r"""<([a-zA-Z][\w-]*)((?:[^<>"']|"[^"]*"|'[^']*')*)>""")
ATTRIBUTE = re.compile(r'''(?<![\w-])(src|href|poster|data-src|srcset|data-srcset|imagesrcset)="([^"]*)"''')
IMPORT = re.compile(r'^import\s*\{([^}]*)\}\s*from\s*["\']\./([\w.-]+)["\'];?[ \t]*$', re.M)
EXPORT_LIST = re.compile(r"^export\s*\{([^}]*)\};?[ \t]*$", re.M)
EXPORT = re.compile(r"^export\s+(?=(?:async\s+function\*?|function\*?|class|const)\s+([\w$]+))", re.M)
LEFTOVER = re.compile(r"^[ \t]*(?:import|export)\b.*|\bimport\s*\(.*|\bimport\.meta\b.*", re.M)


def encoded(data):
    return b64encode(data).decode("ascii")


def data_uri(name):
    path = dist / name
    if path.parent != dist or not path.is_file() or path.suffix not in TYPES:
        raise ValueError(f"Cannot inline {name}")
    return f"data:{TYPES[path.suffix]};base64,{encoded(path.read_bytes())}"


def names(clause):
    """Read the inside of { a, b as c } as (name, alias) pairs."""
    pairs = []
    for item in filter(None, (part.strip() for part in clause.split(","))):
        match = re.fullmatch(r"([\w$]+)(?:\s+as\s+([\w$]+))?", item)
        if not match:
            raise ValueError(f"Unsupported import or export: {item}")
        pairs.append((match[1], match[2] or match[1]))
    return pairs


def joined_modules(entry, folder=None):
    """Join plain ES modules into one script. Anything unusual stops the build.

    Supported: import { a, b as c } from "./x.js", export before a function, class
    or const, and export { a, b as c }. Each module keeps its own scope and runs
    once, in import order.
    """
    folder = folder or dist
    order, active, exports, output = [], [], {}, []

    def add(name):
        if name in exports:
            return
        if name in active:
            raise ValueError("Circular import: " + " > ".join([*active, name]))
        active.append(name)
        code = (folder / name).read_text(encoding="utf-8").replace("\r\n", "\n")
        for match in IMPORT.finditer(code):
            add(match[2])
        public = {match[1]: match[1] for match in EXPORT.finditer(code)}
        for match in EXPORT_LIST.finditer(code):
            public.update({alias: local for local, alias in names(match[1])})

        def bind(match):
            pairs = names(match[1])
            unknown = [local for local, _ in pairs if local not in exports[match[2]]]
            if unknown:
                raise ValueError(f"{name}: {match[2]} does not export {', '.join(unknown)}")
            fields = ", ".join(local if local == alias else f"{local}: {alias}" for local, alias in pairs)
            return f"const {{ {fields} }} = $modules[{order.index(match[2])}];"

        code = EXPORT.sub("", EXPORT_LIST.sub("", IMPORT.sub(bind, code)))
        leftover = LEFTOVER.search(code)
        if leftover:
            raise ValueError(f"{name}: unsupported module syntax: {leftover[0].strip()[:80]}")
        active.pop()
        order.append(name)
        exports[name] = public
        fields = ", ".join(local if local == alias else f"{alias}: {local}" for alias, local in public.items())
        output.append(f"// {name}\n$modules.push((() => {{\n{code}\nreturn {{ {fields} }};\n}})());\n")

    add(entry)
    return "const $modules = [];\n" + "".join(output)


def inline_css(name):
    def embed(match):
        target = match[2]
        return match[0] if target.startswith(("data:", "#")) else f'url("{data_uri(target)}")'

    css = (dist / name).read_text(encoding="utf-8").replace("\r\n", "\n")
    if "@import" in css or "</style" in css.lower():
        raise ValueError(f"{name}: @import and </style cannot be inlined")
    return re.sub(r"""url\(\s*(["']?)([^"')]+)\1\s*\)""", embed, css)


def standalone():
    html = (dist / "index.html").read_text(encoding="utf-8").replace("\r\n", "\n")
    scripts = []

    def attribute(match):
        name, value = match[1], match[2]
        if "srcset" not in name:
            return f'{name}="{data_uri(value)}"' if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", value) else match[0]
        # A data URI contains a comma, so a set of candidates cannot hold one. Keep
        # the last (largest) candidate only.
        return f'{name}="{data_uri(value.split(",")[-1].split()[0])}"' if value else match[0]

    def tag(match):
        kind, attributes = match[1].lower(), match[2]
        if kind == "link" and re.search(r'rel="(?:preload|modulepreload)"', attributes):
            return ""
        if kind == "link" and 'rel="stylesheet"' in attributes:
            return "<style>\n" + inline_css(re.search(r'href="([^"]+)"', attributes)[1]) + "</style>"
        if kind == "script":
            source = re.search(r'\ssrc="([\w.-]+)"', attributes)
            if not source or 'type="module"' not in attributes:
                raise ValueError("Expected only <script type=\"module\" src=\"...\">")
            scripts.append(source[1])
            return "\0script\0"
        if kind == "a":
            return match[0]
        return f"<{match[1]}{ATTRIBUTE.sub(attribute, attributes)}>"

    html = TAG.sub(tag, html)
    if len(scripts) != 1 or html.count(POLICY) != 1:
        raise ValueError("Expected one module script and the documented policy in index.html")
    script = "\n" + joined_modules(scripts[0])
    if re.search(r"</script|<!--", script, re.I):
        raise ValueError("The script text cannot be placed inside HTML")
    # Bind the preview's single script to its exact text. The gateway keeps its
    # same-origin policy and separate files.
    digest = encoded(sha256(script.encode("utf-8")).digest())
    html = html.replace(POLICY, f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
                                "img-src data:; font-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    return re.sub("\0script\0\\s*</script>", lambda _: f'<script type="module">{script}</script>', html)


def package(target=root):
    target = Path(target)
    (target / "preview.html").write_text(standalone(), encoding="utf-8", newline="\n")
    bundle = target / "hybridbox-site.zip"
    with ZipFile(bundle, "w", ZIP_DEFLATED) as archive:
        for item in sorted(dist.iterdir()):
            if item.is_file() and not item.name.startswith("."):
                archive.write(item, item.name)
    with ZipFile(bundle) as archive:
        damaged = archive.testzip()
        if damaged is not None:
            raise ValueError(f"Invalid ZIP member {damaged}")
    print("Created preview.html and hybridbox-site.zip")


def pages(target=root):
    """ZIP the merged static site, every subfolder included, for one-step hosting."""
    target = Path(target)
    node = shutil.which("node")
    if not node:
        raise ValueError("Building the static site needs Node.js 22 or later")
    with tempfile.TemporaryDirectory() as folder:
        site = Path(folder) / "site"
        subprocess.run([node, str(root / "scripts" / "site.mjs"), "--out", str(site)], check=True)
        bundle = target / "hybridbox-pages.zip"
        with ZipFile(bundle, "w", ZIP_DEFLATED) as archive:
            for item in sorted(site.rglob("*")):
                if item.is_file() and not item.name.startswith("."):
                    archive.write(item, item.relative_to(site).as_posix())
        with ZipFile(bundle) as archive:
            damaged = archive.testzip()
            if damaged is not None:
                raise ValueError(f"Invalid ZIP member {damaged}")
            if not {"index.html", "en/index.html", "zh/index.html", "404.html", "install.sh", "install.ps1"} <= set(archive.namelist()):
                raise ValueError("The site bundle is incomplete")
    print("Created hybridbox-pages.zip")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=root, help="folder for the outputs")
    parser.add_argument("--pages", action="store_true", help="also ZIP the merged static site")
    options = parser.parse_args()
    package(options.output)
    if options.pages:
        pages(options.output)
