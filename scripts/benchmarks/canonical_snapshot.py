"""Shared canonical Type A workspace snapshot helpers matching Go protocol.SnapshotManifest.

Implements exact field ordering, omitempty semantics, validation rules (strict
64-char lowercase hex SHA-256 without whitespace, Go int64 bounds for size and
mod_time_ns), and Go encoding/json.Marshal HTML escaping (<, >, &, U+2028,
U+2029) from internal/protocol/snapshot.go:CanonicalTreeSHA256.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from typing import Any

ALLOWED_ENTRY_TYPES = ("file", "dir", "symlink")
ALLOWED_RUNTIME_ARCH_PAIRS = frozenset({
    ("linux-firecracker", "amd64"),
    ("linux-firecracker", "arm64"),
    ("mac-vz", "arm64"),
})
REQUIRED_BIDIRECTIONAL_RESTORES = frozenset({
    ("mac-vz", "arm64", "linux-firecracker", "amd64"),
    ("linux-firecracker", "amd64", "mac-vz", "arm64"),
})

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")

# Exact path component prefixes forbidden inside a /workspace snapshot if
# leaked from guest runtime/system mounts (matched by path segments, NOT raw
# string prefix, so normal workspace paths like data/report.txt or
# run_notes/a.txt are allowed).
FORBIDDEN_RELATIVE_COMPONENT_PREFIXES = (
    ("run", "sbx-secrets"),
    ("run", "sbx-mounts"),
    ("etc", "hybridbox"),
)

# Guest mount origins outside /workspace that must never appear as an entry's
# source_mount / mount_point metadata or included_mounts list.
FORBIDDEN_EXTERNAL_MOUNT_ROOTS = (
    "/run/sbx-secrets",
    "/run/sbx-mounts",
    "/etc/hybridbox",
    "/data",
)


def is_strict_bool(value: Any) -> bool:
    return type(value) is bool


def is_strict_int(value: Any) -> bool:
    return type(value) is int


def is_valid_sha256(value: Any) -> bool:
    """Strictly match 64 lowercase hexadecimal digits (rejects ASCII whitespace)."""
    return isinstance(value, str) and bool(SHA256_RE.match(value))


def is_valid_runtime_arch(runtime: Any, arch: Any) -> bool:
    return (runtime, arch) in ALLOWED_RUNTIME_ARCH_PAIRS


def is_valid_fs_path(rel_path: str) -> bool:
    """Match Go io/fs.ValidPath semantics."""
    if not isinstance(rel_path, str) or not rel_path:
        return False
    if rel_path == ".":
        return True
    if rel_path.startswith("/") or rel_path.endswith("/"):
        return False
    parts = rel_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return False
    return True


def _go_path_clean(p: str) -> str:
    if p == "":
        return "."
    return posixpath.normpath(p)


def _go_path_dir(p: str) -> str:
    d = posixpath.dirname(p)
    return d if d else "."


def _go_path_join(a: str, b: str) -> str:
    if a == "" and b == "":
        return ""
    return _go_path_clean(posixpath.join(a, b))


def _is_forbidden_external_mount(mount_path: str) -> bool:
    if not isinstance(mount_path, str) or not mount_path.startswith("/"):
        return True
    norm = posixpath.normpath(mount_path)
    if norm == "/workspace":
        return False
    for root in FORBIDDEN_EXTERNAL_MOUNT_ROOTS:
        if norm == root or norm.startswith(root + "/"):
            return True
    # Any mount outside /workspace is external to the Type A workspace snapshot.
    return not norm.startswith("/workspace/")


def go_json_marshal(obj: Any) -> bytes:
    """Serialize compact UTF-8 JSON matching Go encoding/json.Marshal escaping."""
    text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    text = (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return text.encode("utf-8")


def normalize_snapshot_entries(
    entries: list[dict[str, Any]],
    *,
    root_path: str = "/workspace",
) -> list[dict[str, Any]]:
    """Validate and canonicalize SnapshotEntry items in Go struct field & path order."""
    if root_path != "/workspace":
        raise ValueError("invalid snapshot root: must be /workspace")
    if not isinstance(entries, list):
        raise ValueError("snapshot entries must be a list")

    normalized: list[dict[str, Any]] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise ValueError("each snapshot entry must be a JSON object")

        rel = raw.get("path")
        entry_type = raw.get("type")
        mode = raw.get("mode")
        size = raw.get("size", 0)
        mod_time_ns = raw.get("mod_time_ns", 0)
        link_target = raw.get("link_target", "")
        chunk_digests = raw.get("chunk_digests")

        if not isinstance(rel, str) or not is_valid_fs_path(rel) or rel == "." or any(ch in rel for ch in ("\\", ":", "\x00")):
            raise ValueError(f"invalid relative workspace path: {rel!r}")
        if not is_strict_int(mode) or mode < 0 or (mode & ~0o1777) != 0:
            raise ValueError(f"invalid snapshot permissions for {rel!r}: {mode!r}")
        if not is_strict_int(size) or size < 0 or size > INT64_MAX:
            raise ValueError(f"invalid int64 snapshot size for {rel!r}: {size!r}")
        if not is_strict_int(mod_time_ns) or mod_time_ns < INT64_MIN or mod_time_ns > INT64_MAX:
            raise ValueError(f"invalid int64 snapshot mod_time_ns for {rel!r}: {mod_time_ns!r}")
        if not isinstance(entry_type, str) or entry_type not in ALLOWED_ENTRY_TYPES:
            raise ValueError(f"unsupported snapshot entry type for {rel!r}: {entry_type!r}")
        if link_target is None:
            link_target = ""
        if not isinstance(link_target, str):
            raise ValueError(f"invalid link_target type for {rel!r}")
        if chunk_digests is None:
            chunk_digests = []
        if not isinstance(chunk_digests, list):
            raise ValueError(f"invalid chunk_digests type for {rel!r}")

        if entry_type != "file" and (size != 0 or len(chunk_digests) != 0):
            raise ValueError(f"only files may carry snapshot content: {rel!r}")
        if entry_type != "symlink" and link_target != "":
            raise ValueError(f"unexpected snapshot link target: {rel!r}")

        if entry_type == "file":
            if (size == 0) != (len(chunk_digests) == 0):
                raise ValueError(f"file size and chunk list mismatch: {rel!r}")
            for digest in chunk_digests:
                if not is_valid_sha256(digest):
                    raise ValueError(f"invalid snapshot chunk digest for {rel!r}: {digest!r}")
        elif entry_type == "symlink":
            if (
                link_target == ""
                or link_target.startswith("/")
                or any(ch in link_target for ch in ("\\", ":", "\x00"))
                or _go_path_clean(link_target) != link_target
                or not is_valid_fs_path(_go_path_join(_go_path_dir(rel), link_target))
            ):
                raise ValueError(f"invalid workspace link target for {rel!r}: {link_target!r}")

        # Exact Go protocol.SnapshotEntry JSON field order and omitempty semantics.
        item: dict[str, Any] = {
            "path": rel,
            "type": entry_type,
            "mode": mode,
            "size": size,
            "mod_time_ns": mod_time_ns,
        }
        if link_target:
            item["link_target"] = link_target
        if chunk_digests:
            item["chunk_digests"] = list(chunk_digests)
        normalized.append(item)

    normalized.sort(key=lambda e: e["path"].encode("utf-8"))

    seen: dict[str, str] = {}
    for item in normalized:
        p = item["path"]
        if p in seen:
            raise ValueError(f"duplicate snapshot path: {p!r}")
        parent = _go_path_dir(p)
        while parent != ".":
            typ = seen.get(parent, "")
            if typ and typ != "dir":
                raise ValueError(f"non-directory snapshot ancestor {parent!r} for {p!r}")
            parent = _go_path_dir(parent)
        seen[p] = item["type"]

    return normalized


def canonical_tree_sha256(
    entries: list[dict[str, Any]],
    *,
    root_path: str = "/workspace",
) -> str:
    """Compute SHA-256 matching internal/protocol/snapshot.go:CanonicalTreeSHA256."""
    normalized = normalize_snapshot_entries(entries, root_path=root_path)
    return hashlib.sha256(go_json_marshal(normalized)).hexdigest()


def check_workspace_hygiene(
    entries: list[dict[str, Any]],
    *,
    root_path: str = "/workspace",
    require_non_empty: bool = True,
    included_mounts: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Validate canonical structure, non-emptiness, and zero secret/external mount leaks.

    Matches forbidden guest system prefixes strictly by path component tuple and
    rejects external mount origins (such as /data/*, /run/sbx-secrets,
    /run/sbx-mounts) without falsely rejecting legitimate workspace-relative
    directories such as data/report.txt or run_notes/a.txt.
    """
    errors: list[str] = []
    if root_path != "/workspace":
        errors.append(f"snapshot root_path must be /workspace, got {root_path!r}")
        return "", errors
    if not isinstance(entries, list):
        errors.append("entries must be a list")
        return "", errors
    if require_non_empty and len(entries) == 0:
        errors.append("workspace snapshot entries must be non-empty")
        return "", errors

    if included_mounts is not None:
        if not isinstance(included_mounts, list):
            errors.append("included_mounts must be a list")
        else:
            for mnt in included_mounts:
                if _is_forbidden_external_mount(mnt):
                    errors.append(f"external mount leaked into snapshot: {mnt!r}")

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        rel = entry.get("path")
        if isinstance(rel, str):
            parts = tuple(p for p in rel.lstrip("/").split("/") if p)
            for forbidden_parts in FORBIDDEN_RELATIVE_COMPONENT_PREFIXES:
                if parts[: len(forbidden_parts)] == forbidden_parts:
                    errors.append(f"forbidden secret or runtime path leaked in manifest: {rel!r}")
                    break
        source_mount = entry.get("source_mount")
        if source_mount is not None and _is_forbidden_external_mount(source_mount):
            errors.append(f"entry {rel!r} originates from external mount {source_mount!r}")

    digest = ""
    try:
        digest = canonical_tree_sha256(entries, root_path=root_path)
    except ValueError as exc:
        errors.append(str(exc))
    return digest, errors
