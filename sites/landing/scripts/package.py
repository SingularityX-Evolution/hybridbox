"""Create a self-contained preview and a ZIP of the unchanged gateway files."""

from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
dist = root / "dist"


def encoded(data):
    return b64encode(data).decode("ascii")


def replace_once(html, before, after):
    if html.count(before) != 1:
        raise ValueError(f"Expected one occurrence of {before}")
    return html.replace(before, after)


def standalone():
    html = (dist / "index.html").read_text(encoding="utf-8")
    # Bind the preview's single script to the exact bundled bytes. The gateway
    # keeps its same-origin policy and separate, cacheable assets.
    script = (dist / "app.js").read_bytes()
    integrity = "sha256-" + encoded(sha256(script).digest())
    html = replace_once(
        html,
        "script-src 'self'; style-src 'self'; img-src 'self'",
        f"script-src '{integrity}'; style-src data:; img-src data:",
    )
    html = replace_once(
        html,
        'src="app.js"',
        f'integrity="{integrity}" src="data:text/javascript;base64,{encoded(script)}"',
    )
    for name, mime in (("brand.css", "text/css"), ("styles.css", "text/css"), ("favicon.svg", "image/svg+xml")):
        data = encoded((dist / name).read_bytes())
        html = replace_once(html, f'href="{name}"', f'href="data:{mime};base64,{data}"')
    return html


def package():
    (root / "preview.html").write_text(standalone(), encoding="utf-8")
    target = root / "hybridbox-site.zip"
    with ZipFile(target, "w", ZIP_DEFLATED) as archive:
        for item in sorted(dist.iterdir()):
            if item.is_file() and not item.name.startswith("."):
                archive.write(item, item.name)
    with ZipFile(target) as archive:
        damaged = archive.testzip()
        if damaged is not None:
            raise ValueError(f"Invalid ZIP member {damaged}")
    print("Created preview.html and hybridbox-site.zip")


if __name__ == "__main__":
    package()
