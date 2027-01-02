#!/usr/bin/env python3
"""Fetch only pinned image inputs; never silently use a floating release URL."""
import argparse, hashlib, json, pathlib, shutil, urllib.request
p=argparse.ArgumentParser();p.add_argument('arch', choices=['arm64','amd64','kernel','juicefs-arm64','juicefs-amd64','firecracker-arm64','firecracker-amd64']);p.add_argument('output', type=pathlib.Path);a=p.parse_args()
m=json.loads(pathlib.Path(__file__).with_name('manifest.json').read_text())
if a.arch=='kernel': v=m['kernel']
elif '-' in a.arch:
    component,arch=a.arch.split('-',1);v=m[component][arch]
else: v=m['lab_cloud_images'][a.arch]
if a.output.exists():
    if hashlib.file_digest(a.output.open('rb'),'sha256').hexdigest()!=v['sha256']: raise SystemExit('existing input checksum mismatch')
else:
    a.output.parent.mkdir(parents=True,exist_ok=True)
    if shutil.disk_usage(a.output.parent).free < 20*1024**3: raise SystemExit('less than 20 GiB free; refusing download')
    tmp=a.output.with_name(a.output.name+'.partial')
    try:
        with urllib.request.urlopen(v['url']) as src, tmp.open('wb') as dst: shutil.copyfileobj(src,dst)
        if hashlib.file_digest(tmp.open('rb'),'sha256').hexdigest()!=v['sha256']: raise SystemExit('download checksum mismatch')
        tmp.replace(a.output)
    finally: tmp.unlink(missing_ok=True)
print(json.dumps({'path':str(a.output.resolve()),'sha256':v['sha256']}))
