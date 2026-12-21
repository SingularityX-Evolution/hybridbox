"""Package the buildless site as a standalone HTML and a static-hosting ZIP."""
from pathlib import Path
from base64 import b64encode
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
html = (dist / "index.html").read_text()
replacements = {
    '<link rel="stylesheet" href="brand.css">': "<style>\n" + (dist / "brand.css").read_text() + "\n</style>",
    '<link rel="stylesheet" href="styles.css">': "<style>\n" + (dist / "styles.css").read_text() + "\n</style>",
    '<script src="app.js" defer></script>': "",
    'srcset="hybrid-landscape-mobile.svg"': 'srcset="data:image/svg+xml;base64,' + b64encode((dist / "hybrid-landscape-mobile.svg").read_bytes()).decode() + '"',
    'src="hybrid-landscape.svg"': 'src="data:image/svg+xml;base64,' + b64encode((dist / "hybrid-landscape.svg").read_bytes()).decode() + '"',
    'href="favicon.svg"': 'href="data:image/svg+xml;base64,' + b64encode((dist / "favicon.svg").read_bytes()).decode() + '"',
    "</body>": "<script>\n" + (dist / "app.js").read_text() + "\n</script>\n</body>",
}
for before, after in replacements.items():
    assert html.count(before) == 1, f"Expected one occurrence: {before}"
    html = html.replace(before, after)
(root / "preview.html").write_text(html)
with ZipFile(root / "hybridbox-site.zip", "w", ZIP_DEFLATED) as archive:
    for item in sorted(dist.iterdir()):
        if item.is_file():
            archive.write(item, item.name)
with ZipFile(root / "hybridbox-site.zip") as archive:
    assert archive.testzip() is None
print("Created preview.html and hybridbox-site.zip")
