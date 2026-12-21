"""Package the selected hybridbox site, with an offline preview for review."""
from pathlib import Path
from base64 import b64encode
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parents[1]
dist = root / 'dist'
html = (dist / 'index.html').read_text()
for name in ('styles.css', 'product.css', 'relationship-diagrams.css'):
    needle = f'<link rel="stylesheet" href="{name}">'
    assert html.count(needle) == 1
    html = html.replace(needle, '<style>\n' + (dist / name).read_text() + '\n</style>')
scripts = []
for name in ('i18n.js', 'translations.js', 'app-translations.js', 'relationship-diagrams.js', 'app.js'):
    needle = f'<script src="{name}" defer></script>'
    assert html.count(needle) == 1
    html = html.replace(needle, '')
    scripts.append('<script>\n' + (dist / name).read_text() + '\n</script>')
for name in ('favicon.svg', 'hero.svg', 'hero-mobile.svg', 'hero-en.svg', 'hero-mobile-en.svg'):
    needle = f'="{name}"'
    assert needle in html
    html = html.replace(needle, '="data:image/svg+xml;base64,' + b64encode((dist / name).read_bytes()).decode() + '"')
html = html.replace('</body>', '\n'.join(scripts) + '\n</body>')
(root / 'preview.html').write_text(html)
with ZipFile(root / 'hybridbox-site.zip', 'w', ZIP_DEFLATED) as archive:
    for file in sorted(dist.iterdir()):
        if file.is_file(): archive.write(file, file.name)
with ZipFile(root / 'hybridbox-site.zip') as archive:
    assert archive.testzip() is None
    for file in dist.iterdir():
        if file.is_file(): assert archive.read(file.name) == file.read_bytes()
print('Created preview.html and hybridbox-site.zip; archive matches dist')
