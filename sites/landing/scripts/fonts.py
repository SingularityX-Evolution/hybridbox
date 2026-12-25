#!/usr/bin/env python3
"""Subset the landing page fonts, or check that they still cover the page's text.

npm install --no-save --prefix /tmp/fonts \
    @fontsource/special-gothic-expanded-one @fontsource-variable/special-gothic \
    @fontsource-variable/martian-mono @fontsource/noto-sans-sc
python3 sites/landing/scripts/fonts.py --packages /tmp/fonts/node_modules
python3 sites/landing/scripts/fonts.py --check

Needs fonttools and brotli. Run it again whenever the Chinese text changes.
"""
import argparse
from pathlib import Path
import subprocess
import sys

from fontTools.ttLib import TTFont

dist = Path(__file__).resolve().parents[1] / "dist"
FONTS = [
    # output, source, Latin range (empty: the page's Chinese text), layout features
    ("wide.woff2", "@fontsource/special-gothic-expanded-one/files/special-gothic-expanded-one-latin-400-normal.woff2",
     "U+0020-007E,U+2014,U+2018,U+2019", "*"),
    ("text.woff2", "@fontsource-variable/special-gothic/files/special-gothic-latin-standard-normal.woff2",
     "U+0020-007E,U+00A0,U+00B7,U+00D7,U+2013,U+2014,U+2018,U+2019,U+201C,U+201D,U+2026,U+2190-2193,U+2713", "*"),
    ("mono.woff2", "@fontsource-variable/martian-mono/files/martian-mono-latin-standard-normal.woff2",
     "U+0020-007E,U+2026", "*"),
    ("sc-400.woff2", "@fontsource/noto-sans-sc/files/noto-sans-sc-chinese-simplified-400-normal.woff2", "", ""),
    ("sc-700.woff2", "@fontsource/noto-sans-sc/files/noto-sans-sc-chinese-simplified-700-normal.woff2", "", ""),
]


def page_text():
    return "".join(path.read_text(encoding="utf-8") for path in sorted(dist.iterdir()) if path.suffix in (".html", ".js"))


def han(text):
    """Chinese characters and full-width marks: everything the Latin fonts lack."""
    return {char for char in text if ord(char) > 0x2E7F or char in "“”‘’·…—"}


def build(packages):
    characters = "".join(sorted(han(page_text())))
    for output, source, latin, features in FONTS:
        wanted = f"--unicodes={latin}" if latin else f"--text={characters}"
        subprocess.run([sys.executable, "-m", "fontTools.subset", str(packages / source), wanted, "--flavor=woff2",
                        f"--layout-features={features}", f"--output-file={dist / output}"], check=True)


def check():
    text, failed = han(page_text()), False
    for output, _, latin, _ in FONTS:
        cmap = TTFont(dist / output).getBestCmap()
        if latin:
            wanted = {chr(code) for code in range(0x20, 0x7F)}
            if "U+2014" in latin:
                wanted.add("—")
            if "U+2019" in latin:
                wanted.add("’")
        else:
            wanted = text
        missing = "".join(sorted(char for char in wanted if ord(char) not in cmap))
        failed = failed or bool(missing)
        print(f"{output}: {len(cmap)} characters, missing: {missing or 'none'}")
    return failed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--packages", type=Path, help="node_modules folder with the @fontsource packages")
    parser.add_argument("--check", action="store_true", help="only report characters missing from the shipped fonts")
    options = parser.parse_args()
    if options.packages:
        build(options.packages)
    elif not options.check:
        parser.error("give --packages or --check")
    sys.exit(check())
