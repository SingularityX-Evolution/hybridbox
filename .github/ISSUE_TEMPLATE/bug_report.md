---
name: Bug report
about: Report a reproducible bug in Hybridbox
title: "[bug]: "
labels: bug
---

## Summary

A clear and concise description of the bug.

## Environment

- **Hybridbox version / commit**: (output of `hbx version` or `git rev-parse --short HEAD`)
- **Component**: (`hbx` / `sbx control` / `sbx agent` / `sbx-relay` / `images` / `web console`)
- **Host OS & Architecture**: (e.g., Linux `amd64` with KVM, macOS Apple Silicon `arm64`, Windows `amd64`)
- **Database Backend** (if control plane): (`sqlite` / `postgres` / `mysql`)

## Steps to Reproduce

1. ...
2. ...
3. ...

## Expected Behavior

What you expected to happen.

## Actual Behavior & Sanitized Logs

Paste relevant error messages or JSON command outputs. **Remove all tokens, private keys, certificates, upstream proxy URLs, and personal/internal hostnames before posting.**

## Security Check

- [ ] I confirm this is **not** a security vulnerability. (Report security vulnerabilities privately per [SECURITY.md](../../SECURITY.md).)
