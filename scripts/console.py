#!/usr/bin/env python3
"""Loopback-only Web console for an existing owned demo lab; no new dependencies.

python3 scripts/console.py start --state /private/tmp/hybridbox-demo
python3 scripts/console.py stop --state /private/tmp/hybridbox-demo
The private console-access.json contains a one-use browser bootstrap URL.
"""
import argparse
import base64
import datetime
import errno
import fcntl
import hashlib
import http.client
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit, parse_qs

if __name__ == '__main__':
    sys.modules['console'] = sys.modules[__name__]

from console_terminal import Terminals, TerminalError, dimensions
from guest_files import FILES_SCRIPT

from dev import Lab, ROOT, load, save, disk_guard, lab_state_dir, manifest_lock

STATIC = ROOT / 'sites/console'
LANDING = ROOT / 'sites/landing/dist'
LOGIN = ROOT / 'sites/login'
CONSOLE_ASSETS = ('app.js', 'styles.css', 'prefs.js', 'theme.css', 'i18n.js', 'work.js',
                  'favicon.svg', 'vendor/xterm/xterm.js',
                  'vendor/xterm/xterm.css', 'vendor/xterm/addon-fit.js')
# Files of the landing page, by exact name. internal/websso/server.go keeps the same
# list and tests on both sides compare it with the directory. The installers stay out.
LANDING_ASSETS = (
    'app.js',
    'architecture.js',
    'arrow.svg',
    'explain.js',
    'favicon.svg',
    'fonts-license.txt',
    'gl.js',
    'language.js',
    'mark.svg',
    'mono.woff2',
    'network.js',
    'pool.js',
    'sandbox.js',
    'sc-400.woff2',
    'sc-700.woff2',
    'scene.js',
    'shaders.js',
    'shapes.js',
    'snapshots.js',
    'still-architecture-closed.webp',
    'still-architecture-open.webp',
    'still-network-off.webp',
    'still-network-on.webp',
    'still-pool-taken.webp',
    'still-pool-waiting.webp',
    'still-sandbox-linux-copied.webp',
    'still-sandbox-linux-created.webp',
    'still-sandbox-linux-deleted.webp',
    'still-sandbox-linux-none.webp',
    'still-sandbox-linux-project.webp',
    'still-sandbox-linux-stopped.webp',
    'still-sandbox-mac-copied.webp',
    'still-sandbox-mac-created.webp',
    'still-sandbox-mac-deleted.webp',
    'still-sandbox-mac-none.webp',
    'still-sandbox-mac-project.webp',
    'still-sandbox-mac-stopped.webp',
    'still-snapshots-tall-0.webp',
    'still-snapshots-tall-1.webp',
    'still-snapshots-tall-2.webp',
    'still-snapshots-tall-3.webp',
    'still-snapshots-tall-4.webp',
    'still-snapshots-wide-0.webp',
    'still-snapshots-wide-1.webp',
    'still-snapshots-wide-2.webp',
    'still-snapshots-wide-3.webp',
    'still-snapshots-wide-4.webp',
    'styles.css',
    'teams.js',
    'text.woff2',
    'use.js',
    'wide.woff2',
    'words.js',
)
CONTENT_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.woff2': 'font/woff2',
    '.webp': 'image/webp',
    '.avif': 'image/avif',
    '.png': 'image/png',
    '.txt': 'text/plain; charset=utf-8',
}
MAX_BODY = 16 * 1024
MAX_STORAGE_BODY = 64 * 1024
ID = re.compile(r'^[a-z][a-z0-9-]{0,62}$')
VOLUME_ID = re.compile(r'^vol-[a-z0-9-]{1,59}$')
REQUEST = re.compile(r'^[a-zA-Z0-9-]{8,80}$')
ACTIVE = ('pending', 'running', 'unknown')
GIB = 1024**3
MAX_VOLUME_GIB = 1024
MAX_VOLUME_BYTES = MAX_VOLUME_GIB * GIB
MAX_TERMINAL_RECEIPTS = 256
RECEIPT_RETENTION_SECONDS = 24 * 3600
FINAL_OPERATION_STATES = ('succeeded', 'failed', 'cancelled')
OP_STATE_RANK = {
    'unknown': 0,
    'pending': 1,
    'running': 2,
    'succeeded': 3,
    'failed': 3,
    'cancelled': 3,
}
DISPATCH_STATE_RANK = {
    'preparing': 0,
    'dispatched': 1,
    'acknowledged': 2,
}
RECEIPT_STATUS_RANK = {
    'creating_volume': 1,
    'created': 2,
    'rejected': 3,
    'submitted': 4,
    'succeeded': 5,
}


def static_asset(path, enterprise):
    """Serve only known product files; URL text never becomes a filesystem path."""
    if path == '/brand.css':
        return LANDING / 'brand.css'
    if path in ('/login', '/login/'):
        return LOGIN / 'index.html'
    for name in ('app.js', 'styles.css'):
        if path == '/login/' + name:
            return LOGIN / name
    if path in ('/console', '/console/', '/console/index.html'):
        return STATIC / 'index.html'
    for name in CONSOLE_ASSETS:
        if path == '/console/' + name:
            return STATIC / name
    if path in ('/', '/index.html'):
        return (LANDING if enterprise else STATIC) / 'index.html'
    for name in LANDING_ASSETS if enterprise else CONSOLE_ASSETS:
        if path == '/' + name:
            return (LANDING if enterprise else STATIC) / name
    return None


class APIError(Exception):
    def __init__(self, status, code, message, volume_id=None, uncertain=False, persistence_failed=False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.volume_id = volume_id
        self.uncertain = uncertain
        self.persistence_failed = persistence_failed


SIZING_ERRORS = {
    'invalid_proxy': '代理地址不可用，请检查代理协议、端口与认证设置。',
    'egress_kek_unavailable': '中继凭据加密服务不可用，请联系管理员。',
    'egress_denied': '出口不可用，请检查节点和代理配置权限。',
    'egress_mode_unavailable': '请升级计算节点 Agent 或选择离线。',
    'egress_daemon_outdated': '请升级出口设备上的 hbx daemon。',
    'egress_choice_required': '请选择网络出口。',
    'invalid_resources': 'CPU 或内存规格无效。内存至少为 512 MiB，按 256 MiB 递增。',
    'resource_sizing_unavailable': '该节点尚未支持自定义规格。请升级节点 Agent，Linux 节点还需升级 Host Helper。',
    'capacity_unavailable': '节点未上报最新容量，请等待节点就绪后重试。',
    'node_capacity': '规格超出节点的单台上限、总预算或当前余量，请减小规格或释放资源。',
    'node_not_ready': '节点运行时或容量检查未就绪。',
    'node_access_unverified': '请先在计算节点页面检查连接。',
    'invalid_state': '只有确认已停止的实例才能改配。',
    'operation_pending': '实例还有未完成或待核对的操作。',
    'revision_conflict': '实例状态已变化，请关闭表单并刷新后重试。',
    'idempotency_conflict': '该请求 ID 已用于其他规格或操作。',
    'name_conflict': '实例名称已存在。',
    'forbidden': '当前身份无权执行此操作。',
    'access_revoked': '实例权限已撤销。',
}


VOLUME_ERRORS = {
    'invalid_volume': 'Volume name or size is invalid.',
    'volume_conflict': 'Volume is attached, referenced, or unsealed and cannot be changed right now.',
    'not_found': 'Volume not found.',
    'forbidden': 'Current account cannot perform this volume operation.',
    'capability_mismatch': 'Target node does not support BDS volumes.',
}

GENERIC_CLI_ERRORS = {
    'not_found': 'Resource not found.',
    'rate_limited': 'Too many requests. Wait a moment and try again.',
    'forbidden': 'Current account cannot perform this operation.',
    'unauthorized': 'Authentication required.',
    'invalid_token': 'Authentication expired.',
}


def sizing_cli_error(message):
    match = re.search(r'control request failed \((400|403|409|429|503) ([a-z_]+)\):', message)
    if match:
        status = int(match[1])
        if match[2] in SIZING_ERRORS:
            return APIError(status, match[2], SIZING_ERRORS[match[2]])
        if status == 429:
            return APIError(429, 'rate_limited', STORAGE_ERRORS['rate_limited'])
    return None


def parse_cli_error(stderr, volume_command=False):
    """Parse structured JSON or text CLI stderr into a bounded APIError.

    Structured JSON http_status always takes precedence over text regexes, and a
    5xx status is never reclassified into a definite 4xx rejection from text.
    """
    if not isinstance(stderr, str) or not stderr.strip():
        return None
    detail = None
    for candidate in (stderr.strip(), *[line.strip() for line in reversed(stderr.splitlines()) if line.strip()]):
        if candidate.startswith('{') and candidate.endswith('}'):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict) and isinstance(parsed.get('error'), dict):
                    detail = parsed['error']
                    break
            except ValueError:
                pass
    message_text = detail.get('message') if isinstance(detail, dict) and isinstance(detail.get('message'), str) else stderr
    structured_status = (
        detail.get('http_status')
        if isinstance(detail, dict) and type(detail.get('http_status')) is int and 400 <= detail['http_status'] <= 599
        else None
    )
    match = re.search(r'control request failed \((400|401|403|404|409|422|429|503) ([a-z_]+)\):', message_text)
    if structured_status is not None:
        status = structured_status
        # Never reclassify 5xx into a definite 4xx rejection from embedded message text.
        if status >= 500:
            if match and int(match[1]) == status and match[2] in ('egress_kek_unavailable', 'database_unavailable'):
                msg = SIZING_ERRORS.get(match[2]) or STORAGE_ERRORS[match[2]]
                return APIError(status, match[2], msg)
            return APIError(status, 'backend_unavailable', 'Control request did not complete.')
        if match and int(match[1]) == status:
            code = match[2]
        else:
            code = {
                401: 'session_required',
                403: 'forbidden',
                404: 'not_found',
                429: 'rate_limited',
            }.get(status, '')
    elif match:
        status = int(match[1])
        code = match[2]
        if status >= 500:
            if code in ('egress_kek_unavailable', 'database_unavailable'):
                msg = SIZING_ERRORS.get(code) or STORAGE_ERRORS[code]
                return APIError(status, code, msg)
            return APIError(status, 'backend_unavailable', 'Control request did not complete.')
    else:
        return None

    if status == 429:
        return APIError(429, 'rate_limited', STORAGE_ERRORS['rate_limited'])
    if status == 401:
        return APIError(401, 'session_required', 'Authentication required.')
    if code in ('invalid_volume', 'volume_conflict'):
        return APIError(status, code, VOLUME_ERRORS[code])
    if volume_command and code in VOLUME_ERRORS:
        return APIError(status, code, VOLUME_ERRORS[code])
    if code in SIZING_ERRORS:
        return APIError(status, code, SIZING_ERRORS[code])
    if code in STORAGE_ERRORS and (volume_command or code != 'not_found'):
        return APIError(status, code, STORAGE_ERRORS[code])
    if code in GENERIC_CLI_ERRORS:
        return APIError(status, code, GENERIC_CLI_ERRORS[code])
    if 400 <= status < 500:
        return APIError(status, code or 'control_error', 'Control request rejected.')
    return None


def volume_cli_error(message):
    return parse_cli_error(message, volume_command=True)


def vm_sizing(body, defaults=False, runtime=None):
    cpu = body.get('vcpu', 2 if defaults else None)
    memory = body.get('memory_mib', 2048 if defaults else None)
    if type(cpu) is not int or not 1 <= cpu <= 1024:
        raise APIError(400, 'invalid_resources', 'vCPU 须为 1 到 1024 的整数，并受节点上限约束。')
    if type(memory) is not int or not 512 <= memory <= 16 * 1024 * 1024 or memory % 256:
        raise APIError(400, 'invalid_resources', '内存至少 512 MiB，按 256 MiB 递增，并受节点上限约束。')
    if runtime == 'linux-firecracker' and (cpu > 32 or cpu != 1 and cpu % 2):
        raise APIError(400, 'invalid_resources', 'Firecracker 支持 1 vCPU 或不超过 32 的偶数 vCPU。')
    return cpu, memory


def object_body(value, fields):
    if not isinstance(value, dict) or set(value) - set(fields):
        raise APIError(400, 'invalid_request', '请求字段不正确')
    return value


STORAGE_FIELDS = {
    'layerfs': ('store_name', 'branch', 'store_dsn_secret_ref', 'endpoint', 'bucket',
                'access_key_secret_ref', 'secret_key_secret_ref'),
    'juicefs': ('volume_name', 'meta_url_secret_ref', 'storage_type', 'bucket', 'endpoint',
                'access_key_secret_ref', 'secret_key_secret_ref'),
    'sshfs': ('host', 'port', 'user', 'remote_path', 'private_key_secret_ref',
              'known_hosts_secret_ref', 'host_key_fingerprint', 'strict_host_key_checking'),
    'ossfs': ('endpoint', 'bucket', 'region', 'prefix', 'use_path_style',
              'access_key_id_secret_ref', 'secret_access_key_secret_ref'),
}
STORAGE_REQUIRED = {
    'layerfs': ('store_name', 'store_dsn_secret_ref'),
    'juicefs': ('volume_name', 'meta_url_secret_ref'),
    'sshfs': ('host', 'user', 'remote_path', 'private_key_secret_ref'),
    'ossfs': ('endpoint', 'bucket', 'access_key_id_secret_ref', 'secret_access_key_secret_ref'),
}
CONTROL_AUTH_EXPIRED = 'The development sign-in has expired. Run dev.py up and try again.'
STORAGE_ERRORS = {
    'storage_plugin_coming_soon': 'This storage plugin is not available yet.',
    'kek_not_configured': 'Managed credentials require an active encryption key.',
    'invalid_credentials': 'Check the credential fields for this driver.',
    'credential_fields_changed': 'Replace exactly the original credential fields.',
    'managed_storage_requires_trusted_node': 'Use S1 or S2 on a project-controlled node.',
    'storage_credentials_denied': 'This assignment cannot access the credentials.',
    'storage_in_use': 'A sandbox or operation still uses this storage.',
    'node_local': 'Rotate node-local credentials on the node.',
    'invalid_storage_driver': 'Unsupported storage driver.',
    'invalid_storage_profile': 'Check the configuration fields for this driver.',
    'invalid_security_tier': 'Choose a supported security tier.',
    'body_too_large': 'Storage requests are limited to 64 KiB.',
    'quota_exceeded': 'Free resources or ask the project owner to adjust the quota.',
    'rate_limited': 'Too many requests. Wait a moment and try again.',
    'invalid_secret_ref': 'Storage secret reference is unavailable.',
    'profile_in_use': 'A sandbox or pending operation still references this profile.',
    'immutable_secret': 'Storage secret ID is unavailable.',
    'immutable_profile': 'Use a new profile ID to change configuration.',
    'not_found': 'Storage profile not found.',
    'invalid_request': 'Invalid storage configuration.',
    'invalid_mount': 'Check the storage profile and mount target.',
    'invalid_environment': 'Invalid sandbox environment.',
    'invalid_node': 'Node unavailable.',
    'environment_mismatch': 'The node no longer advertises this environment.',
    'capability_mismatch': 'The node does not support this configuration.',
    'database_unavailable': 'Control database unavailable.',
    'internal': 'Control request failed.',
    'unauthorized': 'Authentication required.',
    'invalid_token': 'Authentication expired.',
}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate JSON field')
    return result


def valid_id(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def valid_volume_id(value):
    return isinstance(value, str) and VOLUME_ID.fullmatch(value) is not None


def node_bds_supported(node):
    caps = (node or {}).get('capabilities') or []
    return any(
        isinstance(c, dict)
        and c.get('bds') is True
        and c.get('available') is True
        and c.get('network_isolation') is True
        and c.get('runtime') in ('mac-vz', 'linux-firecracker')
        for c in caps
    )


def node_bds_eligible(node):
    return node_bds_supported(node) and (node or {}).get('owner_kind') == 'project'


def parse_utc_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        dt = dt.astimezone(datetime.timezone.utc)
    except (ValueError, OverflowError, TypeError):
        return None
    epoch_floor = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    if dt <= epoch_floor:
        return None
    return dt


def receipt_fingerprint_hash(fingerprint):
    raw = json.dumps(fingerprint, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def receipt_matches_fingerprint(receipt, fingerprint, fp_hash):
    if isinstance(receipt.get('fingerprint_hash'), str) and receipt['fingerprint_hash']:
        return receipt['fingerprint_hash'] == fp_hash
    return receipt.get('fingerprint') == fingerprint


def receipt_uid(row):
    return (
        row.get('project'),
        row.get('actor'),
        row.get('idempotency_key'),
        row.get('attempt_id') or '',
    )


def _write_all(fd, data):
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError('short write')
        written += n


def _fsync_dir(directory):
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as err:
        if err.errno not in (errno.EINVAL, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
    finally:
        os.close(dir_fd)


def _receipt_progress(row):
    return (
        RECEIPT_STATUS_RANK.get(row.get('status'), 2 if row.get('volume_id') else 0),
        bool(row.get('volume_id')),
        row.get('terminal') is True,
        row.get('updated_at', ''),
    )


def compact_volume_receipts(receipts, now=None, protected_keys=()):
    """Keep active/retryable receipts intact and bound archived terminal receipts."""
    if not isinstance(receipts, list):
        return []
    now = now or datetime.datetime.now(datetime.timezone.utc)
    protected = set(protected_keys)
    active = []
    terminal = []
    for row in receipts:
        if not isinstance(row, dict):
            continue
        rkey = (row.get('project', ''), row.get('actor', ''), row.get('idempotency_key', ''))
        if row.get('terminal') is True and row.get('status') == 'succeeded' and rkey not in protected:
            fp_hash = row.get('fingerprint_hash')
            if not fp_hash and isinstance(row.get('fingerprint'), dict):
                fp_hash = receipt_fingerprint_hash(row['fingerprint'])
            entry = {
                'project': row.get('project', ''),
                'actor': row.get('actor', ''),
                'idempotency_key': row.get('idempotency_key', ''),
                'fingerprint_hash': fp_hash or '',
                'status': 'succeeded',
                'volume_id': row.get('volume_id'),
                'updated_at': row.get('updated_at') or now.isoformat(),
                'terminal': True,
            }
            if row.get('attempt_id'):
                entry['attempt_id'] = row['attempt_id']
            terminal.append(entry)
        else:
            active.append(row)
    if len(terminal) > MAX_TERMINAL_RECEIPTS:
        cutoff = now - datetime.timedelta(seconds=RECEIPT_RETENTION_SECONDS)
        recent = [r for r in terminal if (parse_utc_timestamp(r.get('updated_at')) or now) >= cutoff]
        if len(recent) <= MAX_TERMINAL_RECEIPTS:
            terminal = recent
        else:
            terminal = sorted(recent, key=lambda r: r.get('updated_at', ''))[-MAX_TERMINAL_RECEIPTS:]
    return active + terminal


def merge_volume_receipts(disk_receipts, mem_receipts, *, loaded_receipts=None,
                          removed_keys=(), removed_uids=(), protected_keys=()):
    """Three-way baseline merge of volume receipts preventing resurrection of deleted receipts."""
    removed_k = set(removed_keys)
    removed_u = set(removed_uids)
    has_baseline = isinstance(loaded_receipts, list)
    loaded_uids = {receipt_uid(r) for r in loaded_receipts if isinstance(r, dict)} if has_baseline else set()
    mem_list = [r for r in (mem_receipts or []) if isinstance(r, dict)]
    mem_by_uid = {receipt_uid(r): r for r in mem_list}
    disk_list = [r for r in (disk_receipts or []) if isinstance(r, dict)]
    disk_uids = {receipt_uid(r) for r in disk_list}

    merged = {}
    for row in disk_list:
        rkey = (row.get('project'), row.get('actor'), row.get('idempotency_key'))
        uid = receipt_uid(row)
        if rkey in removed_k or uid in removed_u:
            continue
        if has_baseline and uid in loaded_uids and uid not in mem_by_uid:
            continue
        candidate = dict(row)
        if uid in mem_by_uid:
            mem_row = mem_by_uid[uid]
            if _receipt_progress(mem_row) >= _receipt_progress(candidate):
                candidate = dict(mem_row)
        prev = merged.get(rkey)
        if prev is None or _receipt_progress(candidate) >= _receipt_progress(prev):
            merged[rkey] = candidate

    for row in mem_list:
        rkey = (row.get('project'), row.get('actor'), row.get('idempotency_key'))
        uid = receipt_uid(row)
        if rkey in removed_k or uid in removed_u or uid in disk_uids:
            continue
        # Never resurrect a receipt that was present when this lab loaded but removed on disk.
        if has_baseline and uid in loaded_uids:
            continue
        prev = merged.get(rkey)
        if prev is None:
            merged[rkey] = dict(row)
            continue
        prev_uid = receipt_uid(prev)
        if prev_uid != uid and has_baseline and prev_uid not in loaded_uids:
            # Disk already holds a newer attempt that this lab never saw.
            continue
        if _receipt_progress(row) >= _receipt_progress(prev):
            merged[rkey] = dict(row)

    return compact_volume_receipts(list(merged.values()), protected_keys=protected_keys)


def public_endpoint(value):
    if not isinstance(value, str) or re.search(r'[\s@?#\\\x00-\x1f]', value):
        return False
    try:
        url = urlsplit(value)
        return (url.scheme in ('http', 'https') and url.hostname and url.path in ('', '/')
                and url.port != 0)
    except ValueError:
        return False


STORAGE_DRIVERS = tuple(STORAGE_FIELDS)
SECRET_FIELDS = {driver: {key.removesuffix('_secret_ref') for key in fields if key.endswith('_secret_ref')}
                 for driver, fields in STORAGE_FIELDS.items()}
ALL_SECRET_FIELDS = set().union(*SECRET_FIELDS.values())


def check_credentials(values, allowed=ALL_SECRET_FIELDS):
    if (not isinstance(values, dict) or not values or set(values) - allowed
            or any(not isinstance(v, str) or not v.strip() for v in values.values())):
        raise APIError(400, 'invalid_credentials', STORAGE_ERRORS['invalid_credentials'])


def public_plugins(value):
    if (not isinstance(value, dict) or not isinstance(value.get('plugins'), list)
            or type(value.get('managed_credentials_supported')) is not bool):
        raise APIError(502, 'backend_unavailable', 'Invalid catalog.')
    plugins = []
    for row in value['plugins']:
        if not isinstance(row, dict) or row.get('driver') not in (*STORAGE_FIELDS, 'nervafs'):
            raise APIError(502, 'backend_unavailable', 'Invalid plugin.')
        plugin = {k: row[k] for k in ('id', 'driver', 'display_name', 'summary', 'status', 'featured',
                                     'instantiable', 'default_mount_prefix') if type(row.get(k)) in (str, bool)}
        plugin['supported_credential_modes'] = [mode for mode in row.get('supported_credential_modes', [])
                                                if mode in ('managed', 'node_local')]
        for fields in ('config_fields', 'secret_fields'):
            plugin[fields] = [{k: field[k] for k in ('key', 'label', 'description', 'required', 'input_kind',
                                                     'placeholder') if type(field.get(k)) in (str, bool)}
                              for field in row.get(fields, []) if isinstance(field, dict)]
        plugins.append(plugin)
    return {'managed_credentials_supported': value['managed_credentials_supported'], 'plugins': plugins}


def storage_payload(body, project, profile):
    invalid = APIError(400, 'invalid_request', STORAGE_ERRORS['invalid_request'])
    if (not valid_id(body.get('name')) or body.get('project', project) != project
            or (('id' in body or not profile) and not valid_id(body.get('id')))):
        raise invalid
    identity = ('id', 'name', 'project', 'driver', 'credential_mode')
    driver = body.get('driver')
    if driver == 'nervafs':
        raise APIError(400, 'storage_plugin_coming_soon', STORAGE_ERRORS['storage_plugin_coming_soon'])
    if (profile or 'driver' in body or 'credentials' in body) and driver not in STORAGE_DRIVERS:
        raise invalid
    managed = 'credentials' in body or 'secret_id' in body
    mode = 'managed' if managed else 'node_local'
    if body.get('credential_mode', mode) != mode:
        raise invalid
    if 'credentials' in body:
        check_credentials(body['credentials'], SECRET_FIELDS[driver])
    if not profile:
        object_body(body, (*identity, 'credentials'))
        return body if managed else dict(body, project=project)
    if type(body.get('read_only', True)) is not bool:
        raise invalid
    flat = 'config' in body
    if flat:
        object_body(body, (*identity, 'read_only', 'config', 'secret_refs', 'credentials', 'secret_id'))
        config = object_body(body['config'], (k for k in STORAGE_FIELDS[driver] if not k.endswith('_secret_ref')))
        if sum(k in body for k in ('secret_refs', 'credentials', 'secret_id')) != 1:
            raise invalid
        if 'secret_id' in body and not valid_id(body['secret_id']):
            raise invalid
        refs = object_body(body.get('secret_refs', {}), SECRET_FIELDS[driver])
        if any(not valid_id(v) for v in refs.values()):
            raise invalid
        config = {**config, **{k + '_secret_ref': v for k, v in refs.items()}}
    else:
        object_body(body, (*identity, 'read_only', driver))
        config = object_body(body.get(driver), STORAGE_FIELDS[driver])
    if any(not config.get(k) for k in STORAGE_REQUIRED[driver] if not (managed and k.endswith('_secret_ref'))):
        raise invalid
    if bool(config.get('access_key_secret_ref')) != bool(config.get('secret_key_secret_ref')):
        raise invalid
    for key, value in config.items():
        if key == 'port':
            if type(value) is not int or not 1 <= value <= 65535:
                raise invalid
        elif key == 'use_path_style':
            if type(value) is not bool:
                raise invalid
        elif not isinstance(value, str) or re.search(r'[\x00-\x1f\x7f]', value):
            raise invalid
        elif key.endswith('_secret_ref') and not valid_id(value):
            raise invalid
        elif key == 'endpoint' and not public_endpoint(value):
            raise invalid
        elif key == 'host' and re.search(r'[@/?#\\]', value):
            raise invalid
    if driver == 'sshfs':
        if config.get('strict_host_key_checking', 'yes') != 'yes':
            raise invalid
        if 'secret_id' not in body:
            known_hosts = body['credentials'].get('known_hosts') if managed else config.get('known_hosts_secret_ref')
            if bool(known_hosts) == bool(config.get('host_key_fingerprint')):
                raise invalid
    if flat:
        # Do not inflate a full-size credential payload with implicit metadata.
        # The verified project is already sent in the control request header.
        return body
    return dict(body, project=project, read_only=body.get('read_only', True))


def storage_visible(row, profile, project):
    # Control exposes pre-project legacy rows only to the default project.
    return (row.get('project') == project or
            (profile and not row.get('driver') and not row.get('project')))


def public_storage(row, profile, summary=False):
    result = {k: row[k] for k in ('id', 'name', 'project') if isinstance(row.get(k), str)}
    for key in ('kek_id', 'secret_id', 'created_at', 'updated_at'):
        if isinstance(row.get(key), str):
            result[key] = row[key]
    if row.get('credential_mode') in ('managed', 'node_local'):
        result['credential_mode'] = row['credential_mode']
    if type(row.get('has_credentials')) is bool:
        result['has_credentials'] = row['has_credentials']
    if isinstance(row.get('field_keys'), list):
        result['field_keys'] = [k for k in row['field_keys'] if isinstance(k, str) and k in ALL_SECRET_FIELDS]
    if not profile:
        if row.get('driver') in STORAGE_DRIVERS:
            result['driver'] = row['driver']
        return result
    result['read_only'] = row.get('read_only', True) is not False
    driver = row.get('driver')
    if isinstance(driver, str) and driver in STORAGE_FIELDS:
        result['driver'] = driver
        if not summary:
            config = row.get(driver) if isinstance(row.get(driver), dict) else {}
            result[driver] = {k: v for k, v in config.items() if k in STORAGE_FIELDS[driver]
                              and type(v) in (str, bool, int)
                              and (not k.endswith('_secret_ref') or
                                   (row.get('credential_mode') != 'managed' and valid_id(v)))
                              and (k != 'endpoint' or public_endpoint(v))
                              and (k != 'host' or not re.search(r'[@/?#\\]', str(v)))}
    elif not driver:
        # Historical metadata URLs can contain internal host names and local paths.
        if isinstance(row.get('id'), str) and row.get('meta_url') in ('host://' + row['id'], 'host-readonly://' + row['id']):
            result['meta_url'] = row['meta_url']
        elif not summary and valid_id(row.get('secret_ref')):
            result['secret_ref'] = row['secret_ref']
    return result


def storage_mounts(rows):
    if not isinstance(rows, list):
        raise APIError(400, 'invalid_mount', STORAGE_ERRORS['invalid_mount'])
    mounts, targets = [], set()
    for row in rows:
        object_body(row, ('dataset', 'profile_id', 'target', 'read_only', 'required', 'driver'))
        ident, target = row.get('dataset', row.get('profile_id')), row.get('target')
        if row.get('driver') == 'nervafs':
            raise APIError(400, 'storage_plugin_coming_soon', STORAGE_ERRORS['storage_plugin_coming_soon'])
        if (('driver' in row and row['driver'] not in STORAGE_DRIVERS)
                or ('dataset' in row and 'profile_id' in row) or not valid_id(ident)
                or not isinstance(target, str) or not target.startswith('/data/')
                or not valid_id(target[6:]) or target in targets
                or any(type(row.get(k, True)) is not bool for k in ('read_only', 'required'))):
            raise APIError(400, 'invalid_mount', STORAGE_ERRORS['invalid_mount'])
        targets.add(target)
        mounts.append({'dataset': ident, 'target': target, 'read_only': row.get('read_only', True),
                       'required': row.get('required', True), **({'driver': row['driver']} if 'driver' in row else {})})
    return mounts


def request_key(body):
    key = body.get('request_id')
    if not isinstance(key, str) or not REQUEST.fullmatch(key):
        raise APIError(400, 'invalid_request', '需要有效的 request_id')
    return 'web-' + key


def node_versions(node):
    """Keep raw component reports and local update preferences out of /api/state."""
    summary = node.get('version_summary')
    summary = summary if isinstance(summary, dict) else {}

    def release(value):
        if (not isinstance(value, str) or len(value) > 96 or 'dirty' in value.lower()
                or re.search(r'-[0-9]+-g[0-9a-f]+$', value)):
            return None
        number = r'(?:0|[1-9][0-9]*)'
        part = rf'(?:{number}|[0-9]*[a-zA-Z-][a-zA-Z0-9-]*)'
        return value if re.fullmatch(rf'v{number}\.{number}\.{number}(?:-{part}(?:\.{part})*)?', value) else None

    current = release(summary.get('running_version', (node.get('status') or {}).get('agent_version')))
    state = summary.get('state')
    states = ('current', 'available', 'security', 'compatibility')
    result = {'running_version': current or 'unknown', 'state': state if current and state in states else 'unknown'}
    target = release(summary.get('recommended_version'))
    if target:
        result['recommended_version'] = target
    digest = summary.get('digest_prefix')
    if current and isinstance(digest, str) and re.fullmatch('[0-9a-f]{12}', digest):
        result['digest_prefix'] = digest
    deadline = summary.get('drain_deadline')
    if isinstance(deadline, str) and len(deadline) == 20:
        try:
            datetime.datetime.strptime(deadline, '%Y-%m-%dT%H:%M:%SZ')
            result['drain_deadline'] = deadline
        except ValueError:
            pass
    if current and summary.get('would_block') is True:
        result['would_block'] = True
    return result


def public_node(node):
    private = {'address', 'peer_key', 'component_status', 'effective_update_mode', 'guest_helpers',
               'update_policy', 'version_summary'}
    result = {k: v for k, v in node.items() if k not in private}
    result['version_summary'] = node_versions(node)
    if isinstance(node.get('status'), dict):
        result['status'] = {k: v for k, v in node['status'].items() if k not in private}
        if 'agent_version' in result['status']:
            result['status']['agent_version'] = node_versions({'status': node['status']})['running_version']
    return result


def online(node):
    try:
        seen = datetime.datetime.fromisoformat(node['last_seen'].replace('Z', '+00:00'))
        age = (datetime.datetime.now(datetime.timezone.utc) - seen).total_seconds()
        return not node.get('revoked', False) and 0 <= age < 60
    except (KeyError, ValueError, TypeError):
        return False


class Console:
    def __init__(self, state):
        self.state = Path(state).resolve()
        lab = Lab(self.state)
        if not lab.data:
            raise RuntimeError('Start an owned development laboratory first with scripts/dev.py up')
        self.bootstrap_token = secrets.token_urlsafe(32)
        self.session_token = secrets.token_urlsafe(32)
        self.csrf = secrets.token_urlsafe(32)
        self.bootstrap_used = False
        self.created = time.monotonic()
        self.lock = threading.RLock()
        self.exec_slots = threading.BoundedSemaphore(2)
        self.terminals = Terminals(self.validate_terminal, lambda: time.monotonic() - self.created > 8 * 3600)
        self._confirmed_rejected_intents = set()
        self._last_rejected_log_error = None

    def rejected_intents(self):
        manager = getattr(self, 'manager', None)
        if manager is not None:
            return manager.confirmed_rejected_intents
        return self._confirmed_rejected_intents

    def intent_uid(self, item, action):
        aid = item.get('attempt_id') if isinstance(item, dict) else None
        if isinstance(aid, str) and aid:
            return ('aid', aid)
        return ('scope', self.operation_key(item, action))

    def rejected_log_path(self, lab):
        return lab.path / 'rejected-intents.jsonl'

    def record_rejected_intent(self, lab, project, actor, key, *, kind, attempt_id, volume_id=None, code=''):
        if not isinstance(attempt_id, str) or not attempt_id:
            raise ValueError('attempt_id is required for rejected intent records')
        self.rejected_intents().add((project, actor, key, kind, attempt_id))
        entry = {
            'project': project,
            'actor': actor,
            'idempotency_key': key,
            'kind': kind,
            'attempt_id': attempt_id,
            'volume_id': volume_id,
            'code': code,
            'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        line = ('\n' + json.dumps(entry, separators=(',', ':'), ensure_ascii=False) + '\n').encode('utf-8')
        try:
            with manifest_lock(lab.path):
                lab.path.mkdir(parents=True, exist_ok=True, mode=0o700)
                fd = os.open(self.rejected_log_path(lab), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    _write_all(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                _fsync_dir(lab.path)
            self._last_rejected_log_error = None
        except OSError as err:
            self._last_rejected_log_error = str(err)

    def load_rejected_intents(self, lab):
        combined = set()
        valid_kinds = ('sandbox_create', 'volume_create', 'sandbox_start')
        for entry in self.rejected_intents():
            if (isinstance(entry, tuple) and len(entry) == 5
                    and entry[3] in valid_kinds
                    and isinstance(entry[4], str) and entry[4]):
                combined.add(entry)
        path = self.rejected_log_path(lab)
        try:
            with manifest_lock(lab.path):
                try:
                    raw_bytes = path.read_bytes()
                except FileNotFoundError:
                    raw_bytes = None
                if raw_bytes is not None:
                    for raw_line in raw_bytes.splitlines():
                        raw_line = raw_line.strip()
                        if not raw_line:
                            continue
                        try:
                            row = json.loads(raw_line.decode('utf-8'))
                        except (UnicodeDecodeError, ValueError):
                            continue
                        if (isinstance(row, dict)
                                and isinstance(row.get('project'), str) and row['project']
                                and isinstance(row.get('actor'), str) and row['actor']
                                and isinstance(row.get('idempotency_key'), str) and row['idempotency_key']
                                and row.get('kind') in valid_kinds
                                and isinstance(row.get('attempt_id'), str) and row['attempt_id']):
                            combined.add((
                                row['project'], row['actor'], row['idempotency_key'],
                                row['kind'], row['attempt_id'],
                            ))
        except OSError as err:
            self._last_rejected_log_error = str(err)
        return combined

    def _credential_still_needed_on_disk(self, disk, entry_tuple, entry_volume_id=None):
        """Return True when authoritative disk lab.json still holds an unhealed target for entry_tuple."""
        if not isinstance(disk, dict):
            return True
        e_proj, e_actor, e_key, e_kind, e_aid = entry_tuple
        if e_kind in ('sandbox_create', 'sandbox_start'):
            action = 'create' if e_kind == 'sandbox_create' else 'start'
            field = action + '_intents'
            has_acknowledged_same_key = False
            for item in (disk.get(field) or []):
                if not isinstance(item, dict):
                    continue
                if item.get('idempotency_key') == e_key and self.operation_key(item, action)[0] == e_actor:
                    if (item.get('attempt_id') == e_aid
                            and item.get('pre_operation') is True
                            and not item.get('operation_id')):
                        return True
                    if (item.get('pre_operation') is not True
                            or item.get('operation_id')
                            or item.get('dispatch_state') == 'acknowledged'):
                        has_acknowledged_same_key = True
            if e_kind == 'sandbox_create' and valid_volume_id(entry_volume_id) and not has_acknowledged_same_key:
                for row in (disk.get('volume_receipts') or []):
                    if (isinstance(row, dict)
                            and row.get('project') == e_proj
                            and row.get('actor') == e_actor
                            and row.get('idempotency_key') == e_key
                            and row.get('volume_id') == entry_volume_id
                            and row.get('status') == 'created'):
                        return True
            return False
        if e_kind == 'volume_create':
            for row in (disk.get('volume_receipts') or []):
                if (isinstance(row, dict)
                        and row.get('project') == e_proj
                        and row.get('actor') == e_actor
                        and row.get('idempotency_key') == e_key
                        and row.get('attempt_id') == e_aid
                        and row.get('status') == 'creating_volume'
                        and not valid_volume_id(row.get('volume_id'))):
                    return True
            return False
        return True

    def prune_rejected_log(self, lab, candidate_entries):
        if not candidate_entries:
            return set()
        path = self.rejected_log_path(lab)
        valid_kinds = ('sandbox_create', 'volume_create', 'sandbox_start')
        try:
            with manifest_lock(lab.path):
                manifest_file = lab.path / 'lab.json'
                try:
                    disk = load(manifest_file)
                except (OSError, ValueError) as err:
                    self._last_rejected_log_error = str(err)
                    return set()
                if not isinstance(disk, dict):
                    self._last_rejected_log_error = 'existing lab.json is not a JSON object'
                    return set()

                try:
                    raw_bytes = path.read_bytes()
                except FileNotFoundError:
                    self._last_rejected_log_error = None
                    return {
                        k for k in candidate_entries
                        if not self._credential_still_needed_on_disk(disk, k)
                    }

                kept = []
                seen_in_file = set()
                pruned_keys = set()
                had_invalid = False
                for raw_line in raw_bytes.splitlines():
                    raw_line = raw_line.strip()
                    if not raw_line:
                        continue
                    try:
                        decoded = raw_line.decode('utf-8')
                        row = json.loads(decoded)
                    except (UnicodeDecodeError, ValueError):
                        had_invalid = True
                        continue
                    if (not isinstance(row, dict)
                            or row.get('kind') not in valid_kinds
                            or not isinstance(row.get('attempt_id'), str) or not row['attempt_id']):
                        had_invalid = True
                        continue
                    key = (
                        row.get('project'), row.get('actor'), row.get('idempotency_key'),
                        row.get('kind'), row.get('attempt_id'),
                    )
                    seen_in_file.add(key)
                    if key in candidate_entries and not self._credential_still_needed_on_disk(disk, key, row.get('volume_id')):
                        pruned_keys.add(key)
                    else:
                        kept.append(decoded)
                for k in candidate_entries - seen_in_file:
                    if not self._credential_still_needed_on_disk(disk, k):
                        pruned_keys.add(k)
                if pruned_keys or had_invalid:
                    if not kept:
                        path.unlink(missing_ok=True)
                        _fsync_dir(lab.path)
                    else:
                        tmp = path.with_suffix('.jsonl.tmp')
                        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        try:
                            _write_all(fd, ('\n'.join(kept) + '\n').encode('utf-8'))
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        tmp.replace(path)
                        _fsync_dir(lab.path)
            self._last_rejected_log_error = None
            return pruned_keys
        except OSError as err:
            self._last_rejected_log_error = str(err)
            return set()

    def persist_manifest(self, lab, *, removed_intent_scopes=(), removed_intent_uids=(),
                         removed_receipt_keys=(), removed_receipt_uids=(), merge_disk=True):
        """Persist lab.json under a cross-process file lock, failing closed on read errors."""
        removed_intents = set(removed_intent_scopes)
        removed_uids = set(removed_intent_uids)
        project = self.active_project()
        with manifest_lock(lab.path):
            manifest_file = lab.path / 'lab.json'
            disk = None
            if merge_disk:
                try:
                    disk = load(manifest_file)
                except (OSError, ValueError) as error:
                    raise OSError('failed to read existing lab.json under lock') from error
                if not isinstance(disk, dict):
                    raise OSError('existing lab.json is not a JSON object')

            loaded_intents = getattr(lab, '_loaded_intents', None)
            loaded_receipts = getattr(lab, '_loaded_receipts', None)
            if isinstance(disk, dict):
                # Merge sandboxes additively from authoritative disk state.
                merged_sandboxes = list(disk.get('sandboxes', []))
                for box_id in lab.data.get('sandboxes', []):
                    if box_id not in merged_sandboxes:
                        merged_sandboxes.append(box_id)
                lab.data['sandboxes'] = merged_sandboxes

                # Three-way monotonic merge of create_intents / start_intents with disk as authority.
                for action in ('create', 'start'):
                    field = action + '_intents'
                    mem_list = [item for item in lab.data.get(field, []) if isinstance(item, dict)]
                    mem_by_uid = {self.intent_uid(item, action): item for item in mem_list}
                    loaded_by_uid = (
                        {self.intent_uid(item, action): item for item in loaded_intents.get(action, [])}
                        if isinstance(loaded_intents, dict) else {}
                    )
                    merged_intents = []
                    seen_uids = set()
                    for disk_item in (disk.get(field) or []):
                        if not isinstance(disk_item, dict):
                            continue
                        uid = self.intent_uid(disk_item, action)
                        scope = self.operation_key(disk_item, action)
                        if (scope in removed_intents or uid in removed_uids
                                or (uid in loaded_by_uid and uid not in mem_by_uid)):
                            continue
                        entry = dict(disk_item)
                        if uid in mem_by_uid:
                            mem_item = mem_by_uid[uid]
                            base_item = loaded_by_uid.get(uid) or {}
                            # operation_state advances monotonically and never regresses from final state.
                            disk_state = entry.get('operation_state')
                            mem_state = mem_item.get('operation_state')
                            if (mem_state is not None
                                    and mem_state != base_item.get('operation_state')
                                    and disk_state not in FINAL_OPERATION_STATES
                                    and OP_STATE_RANK.get(mem_state, -1) > OP_STATE_RANK.get(disk_state, -1)):
                                entry['operation_state'] = mem_state
                            # dispatch_state advances monotonically: preparing -> dispatched -> acknowledged.
                            disk_disp = entry.get('dispatch_state')
                            mem_disp = mem_item.get('dispatch_state')
                            if (mem_disp is not None
                                    and DISPATCH_STATE_RANK.get(mem_disp, -1) > DISPATCH_STATE_RANK.get(disk_disp, -1)):
                                entry['dispatch_state'] = mem_disp
                            # Preserve established identifiers; only fill missing fields from new changes.
                            for key_name in ('operation_id', 'sandbox_id', 'volume_id'):
                                if not entry.get(key_name) and mem_item.get(key_name):
                                    entry[key_name] = mem_item[key_name]
                            # Once cleared or acknowledged/finalized, pre_operation must never return.
                            if 'pre_operation' in entry and (
                                    'pre_operation' not in mem_item
                                    or entry.get('dispatch_state') == 'acknowledged'
                                    or entry.get('operation_id')
                                    or entry.get('operation_state') in FINAL_OPERATION_STATES):
                                entry.pop('pre_operation', None)
                        merged_intents.append(entry)
                        seen_uids.add(uid)
                    for mem_item in mem_list:
                        uid = self.intent_uid(mem_item, action)
                        scope = self.operation_key(mem_item, action)
                        if uid in seen_uids or uid in loaded_by_uid or uid in removed_uids or scope in removed_intents:
                            continue
                        merged_intents.append(dict(mem_item))
                        seen_uids.add(uid)
                    if merged_intents or field in disk or field in lab.data:
                        lab.data[field] = merged_intents

                protected_keys = {
                    (project, self.operation_key(item, 'create')[0], self.operation_key(item, 'create')[3])
                    for item in lab.data.get('create_intents', [])
                    if isinstance(item, dict) and item.get('operation_state') not in FINAL_OPERATION_STATES
                }
                lab.data['volume_receipts'] = merge_volume_receipts(
                    disk.get('volume_receipts', []),
                    lab.data.get('volume_receipts', []),
                    loaded_receipts=loaded_receipts,
                    removed_keys=removed_receipt_keys,
                    removed_uids=removed_receipt_uids,
                    protected_keys=protected_keys,
                )
            elif 'volume_receipts' in lab.data:
                protected_keys = {
                    (project, self.operation_key(item, 'create')[0], self.operation_key(item, 'create')[3])
                    for item in lab.data.get('create_intents', [])
                    if isinstance(item, dict) and item.get('operation_state') not in FINAL_OPERATION_STATES
                }
                lab.data['volume_receipts'] = compact_volume_receipts(
                    lab.data['volume_receipts'], protected_keys=protected_keys)

            lab.persist()
            lab._loaded_intents = {
                action: [dict(item) for item in lab.data.get(action + '_intents', []) if isinstance(item, dict)]
                for action in ('create', 'start')
            }
            lab._loaded_receipts = [
                dict(row) for row in lab.data.get('volume_receipts', []) if isinstance(row, dict)
            ]

    def lab(self):
        return Lab(self.state)

    def client_config(self, lab):
        return lab.path / 'alice.json'

    def shutdown(self):
        self.terminals.shutdown()

    def request_actor(self):
        # The local demo always uses alice.json. The enterprise manifest is
        # shared by multiple subjects and must never infer a missing actor.
        return self.user['subject'] if hasattr(self, 'user') else 'alice'

    def active_project(self):
        return self.user['project'] if hasattr(self, 'user') else 'poc'

    def control_request(self, method, path, body=None, key=None):
        """Use only the session's own client configuration. Never follow redirects."""
        cfg = load(self.client_config(self.lab()))
        origin = urlsplit(cfg['url'])
        project = self.active_project()
        if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
                or origin.path not in ('', '/') or origin.query or origin.fragment
                or (cfg.get('project') and cfg['project'] != project) or not cfg.get('token')):
            raise APIError(503, 'backend_unavailable', 'Control configuration unavailable.')
        headers = {'Authorization': 'Bearer ' + cfg['token'], 'X-HBX-Project': project}
        if key:
            headers['Idempotency-Key'] = key
        if body is not None:
            headers['Content-Type'] = 'application/json'
        context = ssl.create_default_context(cafile=cfg['ca_file'])
        connection = http.client.HTTPSConnection(origin.hostname, origin.port, context=context, timeout=30)
        try:
            data = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode() if body is not None else None
            connection.request(method, path, data, headers)
            response = connection.getresponse()
            # A local control login can expire while the browser session remains valid.
            if response.status == 401 and not hasattr(self, 'user'):
                raise APIError(503, 'control_auth_expired', CONTROL_AUTH_EXPIRED)
            raw = response.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise APIError(502, 'backend_unavailable', 'Invalid control response.')
            try:
                value = json.loads(raw)
            except ValueError:
                value = None
            if 400 <= response.status <= 599:
                code = value.get('code') if isinstance(value, dict) else None
                if isinstance(code, str) and (code in STORAGE_ERRORS or code in SIZING_ERRORS or code in VOLUME_ERRORS):
                    msg = STORAGE_ERRORS.get(code) or SIZING_ERRORS.get(code) or VOLUME_ERRORS[code]
                    raise APIError(response.status, code, msg)
                raise APIError(response.status, 'control_error', 'Control request failed.')
            if response.status not in (200, 201, 202) or not isinstance(value, (list, dict)):
                raise APIError(502, 'backend_unavailable', 'Invalid control response.')
            return response.status, value
        except (OSError, http.client.HTTPException):
            raise APIError(503, 'backend_unavailable', 'Control request did not complete.') from None
        finally:
            connection.close()

    def storage(self, method, kind, ident, body=None):
        project = self.active_project()
        profile = kind == 'profiles'
        if method != 'GET' and hasattr(self, 'user') and self.user['role'] != 'owner':
            raise APIError(403, 'forbidden', 'Project owner required.')
        if method == 'POST':
            body = storage_payload(body, project, profile)
        if method == 'PUT':
            object_body(body, ('credentials',))
            check_credentials(body.get('credentials'))
        path = '/v1/storage-' + kind + ('/' + ident if ident else '')
        status, value = self.control_request(method, path, body)
        if kind == 'plugins':
            return status, public_plugins(value)
        if method == 'GET' and not ident:
            if not isinstance(value, list):
                raise APIError(502, 'backend_unavailable', 'Invalid control response.')
            return status, [public_storage(row, profile) for row in value if storage_visible(row, profile, project)]
        if not isinstance(value, dict):
            raise APIError(502, 'backend_unavailable', 'Invalid control response.')
        if method == 'DELETE':
            if value.get('id') != ident or value.get('state') != 'deleted':
                raise APIError(502, 'backend_unavailable', 'Invalid deletion response.')
            return status, {'id': ident, 'state': 'deleted'}
        expected = ident or body.get('id')
        if (not valid_id(value.get('id')) or not storage_visible(value, profile, project)
                or (value['id'] != expected if expected else value.get('name') != body.get('name'))):
            raise APIError(404, 'not_found', STORAGE_ERRORS['not_found'])
        return status, public_storage(value, profile)

    def operation_key(self, record, action=None):
        action = action or record.get('action')
        actor = record.get('actor')
        if actor is None and not hasattr(self, 'user'):
            actor = 'alice'
        target = None if action == 'create' else record.get('sandbox_id')
        return actor, action, target, record.get('idempotency_key')

    def allocation_intents(self, lab):
        for action in ('create', 'start'):
            for intent in lab.data.get(action + '_intents', []):
                yield self.operation_key(intent, action), intent

    def known_operations(self, operations):
        scopes = (self.operation_key(op) for op in operations)
        return {scope for scope in scopes if scope[0] and scope[3]}

    def reconcile(self, lab, operations):
        project = self.active_project()
        rejected_mem = self.rejected_intents()
        rejected_all = self.load_rejected_intents(lab)
        removed_uids = set()
        removed_receipt_uids = set()
        healed_rejected = set()
        healed_keys_this_pass = set()
        changed = False
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        def apply_reconcile():
            nonlocal changed
            intents = dict(self.allocation_intents(lab))
            op_scopes = set()
            for op in operations:
                scope = self.operation_key(op)
                if scope[0] and scope[3]:
                    op_scopes.add(scope)
                if scope[0] and scope in intents:
                    intent = intents[scope]
                    op_state = op.get('state')
                    cur_state = intent.get('operation_state')
                    if (op_state is not None
                            and cur_state not in FINAL_OPERATION_STATES
                            and OP_STATE_RANK.get(op_state, -1) > OP_STATE_RANK.get(cur_state, -1)):
                        intent['operation_state'] = op_state
                        changed = True
                    if op.get('id') and not intent.get('operation_id'):
                        intent['operation_id'] = op['id']
                        changed = True
                    if op.get('sandbox_id') and intent.get('sandbox_id') != op['sandbox_id']:
                        intent['sandbox_id'] = op['sandbox_id']
                        changed = True
                    if intent.get('dispatch_state') != 'acknowledged':
                        intent['dispatch_state'] = 'acknowledged'
                        changed = True
                    if 'pre_operation' in intent:
                        intent.pop('pre_operation', None)
                        changed = True
                    if op.get('sandbox_id') and op['sandbox_id'] not in lab.data['sandboxes']:
                        lab.data['sandboxes'].append(op['sandbox_id'])
                        changed = True
                # Mark non-terminal volume receipts terminal once the matching create op finishes.
                if scope[0] and scope[1] == 'create' and scope[3] and op.get('state') in FINAL_OPERATION_STATES:
                    receipt = self.find_volume_receipt(lab, project, scope[0], scope[3])
                    if (receipt is not None and valid_volume_id(receipt.get('volume_id'))
                            and (receipt.get('status') in ('created', 'submitted') or receipt.get('terminal') is not True)):
                        receipt['status'] = 'succeeded'
                        receipt['terminal'] = True
                        receipt['updated_at'] = now_iso
                        self.upsert_volume_receipt(lab, receipt)
                        changed = True

            # Self-heal ONLY exact attempt_id matches for rejected sandbox_create / sandbox_start / volume_create.
            for entry in sorted(rejected_all):
                e_proj, e_actor, e_key, e_kind, e_aid = entry
                if e_proj != project or not e_aid:
                    continue
                if e_kind in ('sandbox_create', 'sandbox_start'):
                    action = 'create' if e_kind == 'sandbox_create' else 'start'
                    field = action + '_intents'
                    items = lab.data.get(field, [])
                    matched_idx = None
                    for idx, item in enumerate(items):
                        if (isinstance(item, dict)
                                and item.get('attempt_id') == e_aid
                                and item.get('idempotency_key') == e_key
                                and self.operation_key(item, action)[0] == e_actor):
                            matched_idx = idx
                            break
                    if matched_idx is None:
                        # Stale credential whose attempt is already gone; prune without touching newer attempts.
                        healed_rejected.add(entry)
                        continue
                    item = items[matched_idx]
                    scope = self.operation_key(item, action)
                    if item.get('pre_operation') is True and not item.get('operation_id') and scope not in op_scopes:
                        items.pop(matched_idx)
                        removed_uids.add(('aid', e_aid))
                        healed_rejected.add(entry)
                        healed_keys_this_pass.add((e_proj, e_actor, e_key))
                        changed = True
                        if e_kind == 'sandbox_create':
                            receipt = self.find_volume_receipt(lab, e_proj, e_actor, e_key)
                            if receipt is not None and receipt.get('status') == 'created':
                                receipt['status'] = 'rejected'
                                receipt['updated_at'] = now_iso
                                self.upsert_volume_receipt(lab, receipt)
                    else:
                        # Attempt was acknowledged or already backed by an op; prune stale credential safely.
                        healed_rejected.add(entry)
                elif e_kind == 'volume_create':
                    receipts = lab.data.get('volume_receipts', [])
                    matched_idx = None
                    for idx, row in enumerate(receipts):
                        if (isinstance(row, dict)
                                and row.get('project') == e_proj
                                and row.get('actor') == e_actor
                                and row.get('idempotency_key') == e_key
                                and row.get('attempt_id') == e_aid):
                            matched_idx = idx
                            break
                    if matched_idx is None:
                        healed_rejected.add(entry)
                        continue
                    row = receipts[matched_idx]
                    if row.get('status') == 'creating_volume' and not valid_volume_id(row.get('volume_id')):
                        receipts.pop(matched_idx)
                        removed_receipt_uids.add((e_proj, e_actor, e_key, e_aid))
                        healed_rejected.add(entry)
                        healed_keys_this_pass.add((e_proj, e_actor, e_key))
                        changed = True
                    else:
                        healed_rejected.add(entry)

        apply_reconcile()
        if changed:
            try:
                self.persist_manifest(
                    lab,
                    removed_intent_uids=removed_uids,
                    removed_receipt_uids=removed_receipt_uids,
                )
                pruned = self.prune_rejected_log(lab, healed_rejected)
                rejected_mem.difference_update(pruned)
                unpersisted = getattr(lab, '_unpersisted_healed_keys', None)
                if isinstance(unpersisted, set):
                    unpersisted.difference_update(healed_keys_this_pass)
            except OSError:
                # Hard gate: record unpersisted heals on this lab so create() refuses new volume
                # allocation for the same key until cleanup persists cleanly.
                unpersisted = getattr(lab, '_unpersisted_healed_keys', None)
                if not isinstance(unpersisted, set):
                    unpersisted = set()
                    lab._unpersisted_healed_keys = unpersisted
                unpersisted.update(healed_keys_this_pass)
        elif healed_rejected:
            pruned = self.prune_rejected_log(lab, healed_rejected)
            rejected_mem.difference_update(pruned)

    def reconcile_operation(self, body):
        """Explicit, authorized control-plane reconciliation without clearing dispatched unknowns."""
        object_body(body, ('request_id',))
        key = request_key(body)
        project = self.active_project()
        caller = self.request_actor()
        is_owner = self.can_manage_limits()
        with self.lock, self.allocation_lock():
            lab = self.lab()
            matching_intents = []
            for action in ('create', 'start'):
                for item in lab.data.get(action + '_intents', []):
                    if isinstance(item, dict) and item.get('idempotency_key') == key:
                        matching_intents.append((action, item))
            matching_receipts = [
                row for row in lab.data.get('volume_receipts', [])
                if isinstance(row, dict) and row.get('project') == project and row.get('idempotency_key') == key
            ]
            if not matching_intents and not matching_receipts:
                raise APIError(404, 'not_found', 'No allocation record found for this request_id.')
            if not is_owner:
                authorized_intents = [(a, i) for a, i in matching_intents if self.operation_key(i, a)[0] == caller]
                authorized_receipts = [r for r in matching_receipts if r.get('actor') == caller]
                if not authorized_intents and not authorized_receipts:
                    raise APIError(403, 'forbidden', 'Only the request actor or project owner can reconcile this request.')
                matching_intents = authorized_intents
                matching_receipts = authorized_receipts
            actors = {self.operation_key(i, a)[0] for a, i in matching_intents} | {r.get('actor') for r in matching_receipts if r.get('actor')}
            known_op_ids = {i.get('operation_id') for _, i in matching_intents if isinstance(i.get('operation_id'), str) and i['operation_id']}
            pre_intent_uids = {self.intent_uid(i, a) for a, i in matching_intents}
            pre_unconfirmed_receipt_uids = {
                receipt_uid(r) for r in matching_receipts
                if r.get('status') == 'creating_volume' and not valid_volume_id(r.get('volume_id'))
            }

            operations = lab.cli('operations') or []
            self.reconcile(lab, operations)
            for op in operations:
                op_actor, _, _, op_key = self.operation_key(op)
                if (op_key == key and op_actor in actors) or (op.get('id') and op['id'] in known_op_ids):
                    return {'status': 'matched', 'operation': op}

            # Compute known volume_id from current receipts/intents.
            vol_id = None
            for actor_id in sorted(actors):
                receipt = self.find_volume_receipt(lab, project, actor_id, key)
                if receipt is not None and valid_volume_id(receipt.get('volume_id')):
                    vol_id = receipt['volume_id']
                    break
            if vol_id is None:
                for _, item in matching_intents:
                    if valid_volume_id(item.get('volume_id')):
                        vol_id = item['volume_id']
                        break

            # If reconcile() healed a rejection credential in memory but failed to persist it, report 503.
            unpersisted = getattr(lab, '_unpersisted_healed_keys', set())
            if any((project, a, key) in unpersisted for a in actors):
                raise APIError(
                    503,
                    'persistence_failed',
                    'Reconciliation cleanup could not be persisted; retry once local storage recovers.',
                    volume_id=vol_id,
                    persistence_failed=True,
                )

            # Never clear dispatched (possibly accepted) intents on an empty operations list!
            # Only provably unsent ('preparing') or already finalized intents may be cleared here.
            removed_uids = set()
            cleared_preparing_actors = set()
            for action in ('create', 'start'):
                field = action + '_intents'
                kept = []
                for item in lab.data.get(field, []):
                    if (isinstance(item, dict)
                            and item.get('idempotency_key') == key
                            and self.operation_key(item, action)[0] in actors):
                        if item.get('dispatch_state') == 'preparing':
                            removed_uids.add(self.intent_uid(item, action))
                            cleared_preparing_actors.add(self.operation_key(item, action)[0])
                            continue
                        if item.get('operation_state') in FINAL_OPERATION_STATES:
                            removed_uids.add(self.intent_uid(item, action))
                            continue
                    kept.append(item)
                if field in lab.data:
                    lab.data[field] = kept

            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            receipt_changed = False
            for actor_id in sorted(cleared_preparing_actors):
                receipt = self.find_volume_receipt(lab, project, actor_id, key)
                if receipt is not None and valid_volume_id(receipt.get('volume_id')) and receipt.get('status') == 'created':
                    receipt['status'] = 'rejected'
                    receipt['updated_at'] = now_iso
                    self.upsert_volume_receipt(lab, receipt)
                    receipt_changed = True

            if removed_uids or receipt_changed:
                self.persist_manifest(lab, removed_intent_uids=removed_uids)

            post_intent_uids = set()
            still_unresolved_intents = []
            for action in ('create', 'start'):
                for item in lab.data.get(action + '_intents', []):
                    if (isinstance(item, dict)
                            and item.get('idempotency_key') == key
                            and self.operation_key(item, action)[0] in actors):
                        post_intent_uids.add(self.intent_uid(item, action))
                        if item.get('operation_state') not in FINAL_OPERATION_STATES:
                            still_unresolved_intents.append(item)
            post_unconfirmed_receipts = [
                r for r in lab.data.get('volume_receipts', [])
                if (isinstance(r, dict)
                    and r.get('project') == project
                    and r.get('actor') in actors
                    and r.get('idempotency_key') == key
                    and r.get('status') == 'creating_volume'
                    and not valid_volume_id(r.get('volume_id')))
            ]
            if still_unresolved_intents or post_unconfirmed_receipts:
                return {'status': 'unresolved', 'volume_id': vol_id}

            did_clear = (
                bool(removed_uids)
                or bool(pre_intent_uids - post_intent_uids)
                or bool(pre_unconfirmed_receipt_uids - {receipt_uid(r) for r in post_unconfirmed_receipts})
            )
            if did_clear:
                return {'status': 'cleared', 'volume_id': vol_id}
            if any(
                (r := self.find_volume_receipt(lab, project, a, key)) is not None and r.get('status') == 'rejected'
                for a in actors
            ):
                return {'status': 'rejected', 'volume_id': vol_id}
            return {'status': 'unresolved', 'volume_id': vol_id}

    def project_catalog(self, lab, catalog=None):
        """Local demo manifests narrow access; enterprise overrides with verified RBAC."""
        owned = set(lab.data.get('sandboxes', []))
        if catalog is None:
            catalog = lab.cli('list') or []
        return [s for s in catalog if s['id'] in owned]

    def can_manage_limits(self):
        return False

    def limits(self):
        path = self.state / 'console-limits.json'
        value = load(path) if path.exists() else {'max_vms': 2}
        maximum = value.get('max_vms')
        if 'max_vms' not in value or (maximum is not None and
                (type(maximum) is not int or not 1 <= maximum <= 10000)):
            raise APIError(503, 'limits_invalid', '配额配置无效，暂不分配资源')
        return {'max_vms': maximum, 'vcpu': 2, 'memory_mib': 2048, 'disk_gib': 1,
                'can_manage': self.can_manage_limits(), 'scope': 'console-allocation'}

    def admin_limits(self, body=None):
        if not self.can_manage_limits():
            raise APIError(403, 'forbidden', '只有项目管理员可以查看和调整配额')
        with self.lock, self.allocation_lock():
            if body is not None:
                object_body(body, ('max_vms',))
                maximum = body.get('max_vms')
                if 'max_vms' not in body or (maximum is not None and
                        (type(maximum) is not int or not 1 <= maximum <= 10000)):
                    raise APIError(400, 'invalid_limit', '运行实例配额必须为 1–10000 的整数，或 null 表示不限数量')
                save(self.state / 'console-limits.json', {'max_vms': maximum})
            return {'limits': self.limits()}

    def snapshot(self):
        with self.lock:
            lab = self.lab()
            catalog = lab.cli('catalog')
            operations = catalog['operations']
            self.reconcile(lab, operations)
            actor = self.request_actor()
            nodes = [node for node in catalog['nodes'] if node.get('role') != 'egress-only'
                     or node.get('owner_kind') == 'project' or node.get('owner') == actor]
            online_ids = catalog.get('online_creator_ids')
            creator = None
            if isinstance(online_ids, list):
                registered = {node['id'] for node in nodes if node.get('role') == 'egress-only'
                              and node.get('owner') == actor and node.get('owner_kind') != 'project'
                              and node.get('project') == self.active_project() and not node.get('revoked')}
                active = sorted(registered.intersection(online_ids))
                creator = {'online_count': len(active), 'online_ids': active}
            sandboxes = self.project_catalog(lab, catalog['sandboxes'])
            owned = {s['id'] for s in sandboxes}
            # Host filesystem recipes, credentials, peer addresses stay server-side.
            for sandbox in sandboxes:
                recipe = sandbox.get('environment', {})
                sandbox['environment'] = {k: recipe[k] for k in ('id', 'arch') if k in recipe}
                sandbox['listening_ports'] = self.sandbox_listening_ports(sandbox)
            safe_nodes = [public_node(node)
                          | {'online': online(node), 'transport_connected': bool(node.get('peer_key') and node.get('address')),
                             'bds': node_bds_supported(node), 'bds_supported': node_bds_supported(node),
                             'bds_eligible': node_bds_eligible(node),
                             'creation': self.creation_choice(lab, node)} for node in nodes]
            profiles = [public_storage(profile, True, summary=True) for profile in catalog['storage']
                        if storage_visible(profile, True, self.active_project())]
            try:
                env = load(lab.path / 'environment.json')
            except FileNotFoundError:
                choices = [n['creation'] for n in safe_nodes if n.get('creation')]
                env = ({'id': choices[0]['environment_id'], 'arch': choices[0]['arch']}
                       if len(choices) == 1 else {'id': '', 'arch': ''})
            result = {'nodes': safe_nodes, 'sandboxes': sandboxes, 'creator_egress': creator,
                    'operations': sorted([o for o in operations if o['sandbox_id'] in owned],
                                         key=lambda o: o['created_at'], reverse=True),
                    'storage': profiles, 'environment': {'id': env['id'], 'arch': env['arch']},
                    'limits': self.limits(),
                    'project': 'poc', 'mode': 'local-demo', 'state_path': str(self.state)}
            if self.can_manage_limits():
                result['inventory'] = self.inventory(lab, operations, sandboxes)
            return result

    def sandbox_can_use(self, sandbox):
        access = sandbox.get('access')
        if access is not None:
            return isinstance(access, dict) and access.get('use') is True
        if hasattr(self, 'user'):
            return ((self.user['role'] == 'owner' or sandbox.get('owner') == self.user['subject'])
                    and self.user['role'] != 'viewer')
        return True

    def sandbox_listening_ports(self, sandbox):
        observed = str(sandbox.get('observed') or '').lower()
        readiness = str(sandbox.get('readiness') or '').lower()
        if (observed != 'running' or readiness != 'ready'
                or sandbox.get('access_revoked') or not self.sandbox_can_use(sandbox)):
            return []
        ports = sandbox.get('listening_ports')
        return list(ports) if isinstance(ports, list) else []

    def owned(self, lab, ident, permission='view'):
        if not isinstance(ident, str) or not ID.fullmatch(ident):
            raise APIError(400, 'invalid_id', '实例 ID 无效')
        if not hasattr(self, 'user') and ident not in lab.data.get('sandboxes', []):
            raise APIError(403, 'foreign_resource', '只能操作本演示登记的实例')
        for sandbox in self.project_catalog(lab):
            if sandbox['id'] == ident:
                access = sandbox.get('access')
                if access is not None:
                    allowed = isinstance(access, dict) and access.get(permission) is True
                elif hasattr(self, 'user'):
                    # Compatibility with older control catalogs remains limited
                    # to their original owner/admin rule, never a shared allow.
                    allowed = (self.user['role'] == 'owner' or sandbox.get('owner') == self.user['subject'])
                    allowed = allowed and (permission == 'view' or self.user['role'] != 'viewer')
                else:
                    allowed = True  # Local demo manifest and CLI still enforce ownership.
                if not allowed:
                    raise APIError(403, 'forbidden', '此实例的操作权限不足或已撤销')
                return sandbox
        raise APIError(404, 'not_found', '实例不在控制面目录中')

    def members(self):
        return self.lab().cli('members')

    def shares(self, ident, body=None, revoke=False):
        lab = self.lab()
        self.owned(lab, ident, 'share')
        if body is None:
            return lab.cli('share', 'list', ident)
        object_body(body, ('subject',) if revoke else ('subject', 'permission'))
        subject = body.get('subject')
        if not isinstance(subject, str) or not subject.strip() or len(subject.encode()) > 2048 or '\x00' in subject:
            raise APIError(400, 'invalid_member', '请选择有效的项目成员')
        if revoke:
            return lab.cli('share', 'revoke', ident, '--member', subject)
        permission = body.get('permission')
        if permission not in ('view', 'use', 'manage'):
            raise APIError(400, 'invalid_permission', '请选择查看、使用或管理权限')
        return lab.cli('share', 'set', ident, '--member', subject, '--permission', permission)

    def inventory(self, lab, operations, catalog=None):
        # Read only project-registered resource roots, never the user's ~/.lima.
        # Other registered test labs contribute read-only host capacity, not authority.
        if catalog is None:
            catalog = lab.cli('list') or []
        registry = lab_state_dir(ROOT) / 'resource-roots.json'
        roots = load(registry) if not getattr(self, 'isolated_project', False) and registry.exists() else []
        roots = {Path(root).resolve() for root in roots} | {lab.path.resolve()}
        homes = {home.resolve() for root in roots for home in root.glob('**/lima')}
        active_ids = {s['id'] for s in catalog if s.get('observed') not in ('stopped', 'deleted')}
        catalog_ids = {s['id'] for s in catalog}
        pending_ids = {o['sandbox_id'] for o in operations
                       if o['state'] in ACTIVE and o['action'] in ('create', 'start')}
        unresolved = {o.get('id', o.get('idempotency_key', o['sandbox_id'])) for o in operations
                      if o['state'] == 'unknown' and o['action'] in ('create', 'start')}
        known_keys = self.known_operations(operations)
        reservations = set()
        for key, intent in self.allocation_intents(lab):
            if key in known_keys or intent.get('operation_state') in ('succeeded', 'failed', 'cancelled'):
                continue
            # A request with no verified operation is unsafe even with no quota.
            if intent.get('operation_state') not in ('pending', 'running'):
                unresolved.add(key)
            if intent.get('sandbox_id'):
                pending_ids.add(intent['sandbox_id'])
            else:
                reservations.add(key)
        actual_ids, untracked, untracked_running, sources = set(), set(), set(), []
        actual_running = 0
        status = 'known'
        for home in sorted(homes):
            root = next((root for root in sorted(roots, key=lambda x: len(x.parts), reverse=True)
                         if home.is_relative_to(root)), home.parent)
            source = {'name': str(Path(root.name) / home.relative_to(root).parent),
                      'running': 0, 'stopped': 0, 'unknown': 0, 'instances': []}
            sources.append(source)
            try:
                proc = subprocess.run(['limactl', 'list', '--json'],
                                      env={**os.environ, 'LIMA_HOME': str(home)},
                                      capture_output=True, text=True, timeout=15)
                if proc.returncode:
                    raise ValueError('inventory command failed')
                items = [json.loads(line) for line in proc.stdout.splitlines()]
                records = {}
                for record_path in (home.parent / 'instances').glob('*/record.json'):
                    record = load(record_path)
                    if not isinstance(record, dict) or not isinstance(record.get('Sandbox'), dict):
                        raise ValueError('invalid runtime record')
                    ident = record['Sandbox'].get('id')
                    if ident == record_path.parent.name and ID.fullmatch(ident):
                        records[record.get('Name')] = ident
                for item in items:
                    name, observed = item['name'], item['status']
                    if not isinstance(name, str) or not isinstance(observed, str):
                        raise ValueError('invalid runtime entry')
                    ident = records.get(name)
                    source['instances'].append({'name': name, 'state': observed,
                                                'sandbox_id': ident, 'managed': ident in catalog_ids})
                    if observed == 'Stopped':
                        source['stopped'] += 1
                        continue
                    if observed == 'Running':
                        source['running'] += 1
                        actual_running += 1
                    else:
                        source['unknown'] += 1
                        status = 'unknown'
                    if ident and ident in catalog_ids:
                        actual_ids.add(ident)
                    else:
                        untracked.add((str(home), name))
                        if observed == 'Running':
                            untracked_running.add((str(home), name))
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                source['unknown'] += 1
                status = 'unknown'
        return {'scope': 'project', 'status': status,
                'running': sum(s.get('observed') == 'running' for s in catalog),
                'stopped': sum(s.get('observed') == 'stopped' for s in catalog),
                'pending': len(pending_ids), 'unresolved': len(unresolved),
                'actual_running': actual_running, 'untracked_running': len(untracked_running),
                'allocated': len(active_ids | pending_ids | actual_ids) + len(untracked) + len(reservations),
                'sources': sources}

    def capacity(self, lab, operations, new_disk):
        inventory = self.inventory(lab, operations)
        if inventory['status'] != 'known':
            raise APIError(503, 'inventory_unknown', '无法确认已登记 VM 的真实状态，暂不分配资源')
        if inventory['unresolved']:
            raise APIError(409, 'reconciliation_required', '有创建或启动请求的结果尚未确认，请先核对操作记录；调整配额不会跳过核对')
        maximum = self.limits()['max_vms']
        if maximum is not None and inventory['allocated'] >= maximum:
            raise APIError(409, 'vm_limit', f"当前配额占用 {inventory['allocated']} 台，运行配额为 {maximum} 台；管理员可在资源配额中调整")
        try:
            disk_guard(lab.path, reserve_bytes=6 * GIB if new_disk else GIB)
        except RuntimeError as error:
            action = '创建实例' if new_disk else '启动实例'
            raise APIError(409, 'disk_budget', f'{action}失败：{error}') from error

    def local_node_ids(self, lab):
        return {load(lab.path / name / 'node.json').get('node_id')
                for name in ('node-a', 'node-b') if (lab.path / name / 'node.json').is_file()}

    def remote_target(self, lab, node, sandbox=None):
        if node['id'] in self.local_node_ids(lab):
            return False
        shared_instance = (isinstance(sandbox, dict) and sandbox.get('node_id') == node['id']
                           and sandbox.get('project') == node.get('project')
                           and isinstance(sandbox.get('access'), dict)
                           and sandbox['access'].get('manage') is True)
        if (not hasattr(self, 'user') or node.get('project') != self.user['project'] or
                not (node.get('owner_kind') == 'project' or
                     (node.get('owner_kind', '') in ('', 'legacy_member') and
                      (node.get('owner') == self.user['subject'] or shared_instance)))):
            raise APIError(403, 'foreign_node', '只能使用当前项目已批准的计算节点')
        return True

    def node_capability(self, node):
        supported = {('mac-vz', 'arm64'), ('linux-firecracker', 'arm64'), ('linux-firecracker', 'amd64')}
        choices = [c for c in ((node or {}).get('capabilities') or [])
                   if (c.get('runtime'), c.get('arch')) in supported and
                   c.get('available') is True and c.get('network_isolation') is True]
        if not node or not online(node) or len(choices) != 1:
            raise APIError(409, 'node_unavailable', '需要在线且运行时、架构和网络隔离已验证的计算节点')
        if node.get('owner_kind') == 'project':
            # Keep capabilities visible for probing, but never authorize a stale lease.
            epoch = node.get('access_lease_epoch')
            lease = node.get('lease')
            try:
                verified = datetime.datetime.fromisoformat((node.get('access_verified_at') or '').replace('Z', '+00:00'))
                verified = verified > datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
            except (AttributeError, TypeError, ValueError):
                verified = False
            if ((node.get('status') or {}).get('phase') != 'ready' or
                    not verified or type(epoch) is not int or epoch < 1 or
                    node.get('lease_epoch', epoch) != epoch or
                    (lease is not None and (not isinstance(lease, dict) or lease.get('epoch') != epoch))):
                raise APIError(409, 'node_unavailable', '目标节点运行时或授权连接尚未就绪，请在计算节点中完成检查')
        return choices[0]

    def creation_choice(self, lab, node):
        try:
            capability = self.node_capability(node)
            remote = self.remote_target(lab, node)
            recipe = self.remote_recipe(lab, node, capability) if remote else load(lab.path / 'environment.json')
            if recipe.get('arch') != capability['arch'] or (not remote and capability['runtime'] != 'mac-vz'):
                return None
            return {'runtime': capability['runtime'], 'arch': capability['arch'], 'environment_id': recipe['id']}
        except (APIError, OSError, ValueError, KeyError):
            return None

    def remote_capacity(self, lab, operations, node):
        # Measurements are advisory; the target Agent performs the authoritative
        # locked admission immediately before creating or starting compute.
        self.node_capability(node)
        catalog = lab.cli('list') or []
        pending = {o['sandbox_id'] for o in operations if o['state'] in ACTIVE and o['action'] in ('create', 'start')}
        known_keys = self.known_operations(operations)
        unresolved = [i for key, i in self.allocation_intents(lab)
                      if key not in known_keys and
                      i.get('operation_state') not in ('succeeded', 'failed', 'cancelled')]
        if unresolved or any(o['state'] == 'unknown' and o.get('node_id') == node['id'] for o in operations):
            raise APIError(409, 'reconciliation_required', '有分配请求尚未核对，暂不重复分配资源')
        allocated = {s['id'] for s in catalog if s.get('observed') not in ('stopped', 'deleted')} | pending
        maximum = self.limits()['max_vms']
        if maximum is not None and len(allocated) >= maximum:
            raise APIError(409, 'vm_limit', f'当前可见配额占用 {len(allocated)} 台，控制台配额为 {maximum} 台；目标节点仍会独立检查宿主预算')

    def remote_recipe(self, lab, node, capability):
        recipes = (node.get('status') or {}).get('environments') or []
        if node.get('owner_kind') != 'project':
            if capability['runtime'] == 'mac-vz' and capability['arch'] == 'arm64' and recipes:
                if (node.get('status') or {}).get('phase') != 'ready':
                    raise APIError(409, 'node_unavailable', '目标节点运行时尚未就绪')
            else:
                return self.legacy_linux_recipe(lab, node, capability)
        compatible = [v for v in recipes if v.get('arch') == capability['arch']]
        slim = [v for v in compatible if v.get('id') == 'debian-slim-' + capability['arch']]
        if len(slim) == 1:
            compatible = slim
        if len(compatible) != 1:
            raise APIError(409, 'environment_unavailable', '目标节点需要一个与运行架构匹配的已批准镜像')
        recipe = compatible[0]
        source = urlsplit(recipe.get('image', ''))
        if (not ID.fullmatch(recipe.get('id', '')) or source.scheme != 'https' or not source.netloc or
                source.username or source.password or source.fragment or recipe.get('helper_path') or
                not re.fullmatch(r'[a-f0-9]{64}', recipe.get('image_sha256', ''))):
            raise APIError(409, 'environment_unavailable', '目标节点镜像清单无效，不能使用网关本机镜像代替')
        if capability['runtime'] == 'linux-firecracker':
            kernel = urlsplit(recipe.get('kernel', ''))
            if (kernel.scheme != 'https' or not kernel.netloc or kernel.username or kernel.password or
                    kernel.fragment or not re.fullmatch(r'[a-f0-9]{64}', recipe.get('kernel_sha256', ''))):
                raise APIError(409, 'environment_unavailable', 'Linux 节点需要已批准的内核及校验值')
        return recipe

    def legacy_linux_recipe(self, lab, node, capability):
        # Legacy agents do not advertise recipes. Only an operator-managed,
        # private approval bound to this exact node/owner/project may supply one.
        path = lab.path / 'node-environments.json'
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 1024 * 1024:
                raise ValueError('unsafe approval file')
            approvals = load(path)
            entry = approvals.get(node['id']) if isinstance(approvals, dict) else None
            if (not isinstance(entry, dict) or set(entry) != {'project', 'owner', 'runtime', 'environment'} or
                    entry['project'] != node.get('project') or entry['owner'] != node.get('owner') or
                    entry['runtime'] != capability['runtime'] or capability['runtime'] != 'linux-firecracker'):
                raise ValueError('missing or mismatched approval')
            recipe = entry['environment']
            fields = {'id', 'arch', 'image', 'image_sha256', 'kernel', 'kernel_sha256', 'helper_path'}
            if (not isinstance(recipe, dict) or set(recipe) != fields or
                    not all(isinstance(v, str) and v for v in recipe.values()) or
                    not ID.fullmatch(recipe['id']) or recipe['arch'] != capability['arch'] or
                    any(not re.fullmatch(r'[a-f0-9]{64}', recipe[k]) for k in ('image_sha256', 'kernel_sha256')) or
                    any(not recipe[k].startswith('/') or '..' in Path(recipe[k]).parts or '\x00' in recipe[k]
                        for k in ('image', 'kernel', 'helper_path'))):
                raise ValueError('invalid target recipe')
        except (OSError, ValueError) as error:
            raise APIError(409, 'environment_unavailable', '目标 Linux 节点缺少匹配的已批准镜像配置') from error
        return recipe

    def remote_environment(self, lab, node, capability):
        recipe = self.remote_recipe(lab, node, capability)
        directory = lab.path / 'remote-environments'
        directory.mkdir(mode=0o700, exist_ok=True)
        if directory.is_symlink():
            raise APIError(503, 'environment_unavailable', '镜像清单目录不安全')
        path = directory / (node['id'] + '.json')
        save(path, recipe)
        return path

    def egress_profile(self, body):
        object_body(body, ('url',))
        url = body.get('url')
        if not isinstance(url, str) or not 1 <= len(url.encode()) <= 4096 or not re.fullmatch(r'(?:https?|socks5h?)://[^/?#\s]+/?', url):
            raise APIError(400, 'invalid_proxy', '请输入标准代理地址。订阅请使用本机 daemon。')
        try:
            profile = self.lab().cli('egress', 'profile', '--stdin', stdin=url)
        except RuntimeError as error:
            rejection = sizing_cli_error(str(error))
            if rejection:
                raise rejection from None
            raise APIError(400, 'invalid_proxy', '代理地址不可用，请检查协议和中继配置') from None
        return {'id': profile['id']}

    def list_volumes(self):
        project = self.active_project()
        actor = self.request_actor()
        lab = self.lab()
        try:
            raw_volumes = lab.cli('volume', 'ls') or []
        except RuntimeError as error:
            rejection = volume_cli_error(str(error))
            if rejection:
                raise rejection from None
            raise
        if not isinstance(raw_volumes, list):
            raise APIError(502, 'backend_unavailable', 'Invalid volume listing.')
        sandboxes = self.project_catalog(lab)
        active_sandboxes = [s for s in sandboxes if str(s.get('observed') or '').lower() != 'deleted']
        by_id = {s['id']: s for s in active_sandboxes if isinstance(s.get('id'), str)}
        try:
            operations = lab.cli('operations') or []
        except Exception:
            operations = []
        active_op_sandboxes = {
            o.get('sandbox_id') for o in operations
            if isinstance(o, dict) and o.get('state') in ACTIVE and isinstance(o.get('sandbox_id'), str)
        }
        now = datetime.datetime.now(datetime.timezone.utc)
        result = []
        for row in raw_volumes:
            if not isinstance(row, dict) or not valid_volume_id(row.get('id')):
                continue
            if row.get('project') and row['project'] != project:
                continue
            vol_id = row['id']
            attached_id = row.get('attached_sandbox_id') if isinstance(row.get('attached_sandbox_id'), str) else ''
            ref_sandboxes = [
                s for s in active_sandboxes
                if s.get('volume_id') == vol_id or (attached_id and s.get('id') == attached_id)
            ]
            refs = [
                {'id': s['id'], 'name': s.get('name', s['id']), 'observed': s.get('observed', '')}
                for s in ref_sandboxes
            ]
            attached_name = by_id.get(attached_id, {}).get('name', '') if attached_id else ''
            state = row.get('state') if isinstance(row.get('state'), str) else 'available'
            unsealed = row.get('unsealed') is True
            writer_epoch = row.get('writer_epoch', 0)
            lease_raw = row.get('lease_expires_at', '')
            lease_dt = parse_utc_timestamp(lease_raw)
            has_lease = lease_dt is not None
            lease_active = has_lease and now < lease_dt
            lease_expired = has_lease and now >= lease_dt
            # Normal running writers hold state == attached, unsealed == True, and an unexpired lease.
            # Fail-closed: fence recovery requires a valid parsed expired lease and positive writer_epoch.
            recover_eligible = (
                state == 'attached'
                and unsealed
                and type(writer_epoch) is int
                and writer_epoch >= 1
                and has_lease
                and lease_expired
            )
            deletable = (
                not unsealed
                and state in ('available', 'hibernated')
                and not refs
                and not attached_id
            )
            owner = row.get('owner', '')
            owned_by_actor = (not owner) or (owner == actor)
            has_live_ref = any(
                str(s.get('observed') or '').lower() not in ('stopped', 'deleted')
                or s.get('id') in active_op_sandboxes
                for s in ref_sandboxes
            )
            attachable = (
                owned_by_actor
                and not unsealed
                and state in ('available', 'hibernated')
                and not lease_active
                and not attached_id
                and not has_live_ref
            )
            result.append({
                'id': vol_id,
                'name': row.get('name', ''),
                'project': row.get('project', project),
                'owner': owner,
                'size_bytes': row.get('size_bytes', 0),
                'state': state,
                'attached_sandbox_id': attached_id,
                'attached_sandbox_name': attached_name,
                'attached_node_id': row.get('attached_node_id', ''),
                'writer_epoch': writer_epoch,
                'sequence': row.get('sequence', 0),
                'root': row.get('root', ''),
                'lease_expires_at': lease_raw,
                'lease_active': lease_active,
                'lease_expired': lease_expired,
                'recover_eligible': recover_eligible,
                'server_time': now.isoformat(),
                'unsealed': unsealed,
                'in_use': bool(refs) or state == 'attached' or bool(attached_id),
                'deletable': deletable,
                'attachable': attachable,
                'referenced_sandboxes': refs,
            })
        return result

    def create_volume(self, body):
        object_body(body, ('name', 'size_gib', 'size_bytes'))
        name = body.get('name')
        if not valid_id(name):
            raise APIError(400, 'invalid_volume', 'Volume name must start with a lowercase letter and use up to 63 lowercase letters, digits or hyphens.')
        has_gib = 'size_gib' in body
        has_bytes = 'size_bytes' in body
        if has_gib == has_bytes:
            raise APIError(400, 'invalid_volume', 'Specify either size_gib (1-1024) or 4096-aligned size_bytes.')
        if has_gib:
            size_gib = body['size_gib']
            if type(size_gib) is not int or not 1 <= size_gib <= MAX_VOLUME_GIB:
                raise APIError(400, 'invalid_volume', 'size_gib must be an integer between 1 and 1024.')
            size_bytes = size_gib * GIB
        else:
            size_bytes = body['size_bytes']
            if type(size_bytes) is not int or not 0 < size_bytes <= MAX_VOLUME_BYTES or size_bytes % 4096:
                raise APIError(400, 'invalid_volume', 'size_bytes must be a positive 4096-byte multiple up to 1 TiB.')
        try:
            vol = self.lab().cli('volume', 'create', '--name', name, '--size-bytes', str(size_bytes))
        except RuntimeError as error:
            rejection = volume_cli_error(str(error))
            if rejection:
                raise rejection from None
            raise
        if not isinstance(vol, dict) or not valid_volume_id(vol.get('id')):
            raise APIError(502, 'backend_unavailable', 'Invalid volume creation response.')
        return vol

    def delete_volume(self, volume_id):
        if not valid_volume_id(volume_id):
            raise APIError(400, 'invalid_volume', 'Invalid volume ID.')
        try:
            result = self.lab().cli('volume', 'delete', volume_id, '--yes')
        except RuntimeError as error:
            rejection = volume_cli_error(str(error))
            if rejection:
                raise rejection from None
            raise
        if not isinstance(result, dict):
            raise APIError(502, 'backend_unavailable', 'Invalid volume deletion response.')
        return result

    def recover_volume_fence(self, volume_id, body):
        if not valid_volume_id(volume_id):
            raise APIError(400, 'invalid_volume', 'Invalid volume ID.')
        object_body(body, ('writer_epoch', 'confirm'))
        if body.get('confirm') is not True:
            raise APIError(400, 'invalid_request', 'Fence recovery requires explicit confirm: true.')
        epoch = body.get('writer_epoch')
        if type(epoch) is not int or not 1 <= epoch < 2**64:
            raise APIError(400, 'invalid_request', 'writer_epoch must be a positive integer.')
        try:
            result = self.lab().cli('volume', 'recover-fence', volume_id, '--writer-epoch', str(epoch), '--yes')
        except RuntimeError as error:
            rejection = volume_cli_error(str(error))
            if rejection:
                raise rejection from None
            raise
        if not isinstance(result, dict):
            raise APIError(502, 'backend_unavailable', 'Invalid fence recovery response.')
        return result

    def find_volume_receipt(self, lab, project, actor, key):
        for receipt in lab.data.get('volume_receipts', []):
            if (isinstance(receipt, dict)
                    and receipt.get('project') == project
                    and receipt.get('actor') == actor
                    and receipt.get('idempotency_key') == key
                    and (valid_volume_id(receipt.get('volume_id')) or receipt.get('status') == 'creating_volume')):
                return receipt
        return None

    def upsert_volume_receipt(self, lab, entry):
        receipts = lab.data.setdefault('volume_receipts', [])
        target = (entry.get('project'), entry.get('actor'), entry.get('idempotency_key'))
        for idx, row in enumerate(receipts):
            if (isinstance(row, dict)
                    and (row.get('project'), row.get('actor'), row.get('idempotency_key')) == target):
                receipts[idx] = dict(entry)
                return
        receipts.append(dict(entry))

    def remove_volume_receipt(self, lab, project, actor, key):
        target = (project, actor, key)
        lab.data['volume_receipts'] = [
            row for row in lab.data.get('volume_receipts', [])
            if not (isinstance(row, dict)
                    and (row.get('project'), row.get('actor'), row.get('idempotency_key')) == target)
        ]

    def create(self, body):
        object_body(body, ('name', 'node_id', 'request_id', 'vcpu', 'memory_mib', 'disk_gib', 'disk',
                           'volume_id', 'auto_bds_volume', 'egress', 'mounts', 'security_tier', 'toolchains'))
        toolchains = body.get('toolchains', False)
        if type(toolchains) is not bool:
            raise APIError(400, 'invalid_request', 'toolchains must be a boolean.')
        mounts = storage_mounts(body.get('mounts', []))
        # Keep legacy profile_id requests unchanged. Control also defaults any
        # managed mount without an explicit tier to S1 at assignment time.
        send_tier = 'security_tier' in body or any('dataset' in row for row in body.get('mounts', []))
        tier = body.get('security_tier', 's1')
        if tier not in ('s0', 's1', 's2'):
            raise APIError(400, 'invalid_security_tier', STORAGE_ERRORS['invalid_security_tier'])
        auto_bds = body.get('auto_bds_volume', False)
        if type(auto_bds) is not bool:
            raise APIError(400, 'invalid_volume', 'auto_bds_volume must be a boolean.')
        volume_id = body.get('volume_id')
        if volume_id is not None and not valid_volume_id(volume_id):
            raise APIError(400, 'invalid_volume', 'Invalid volume ID.')
        if volume_id and auto_bds:
            raise APIError(400, 'invalid_volume', 'Choose either volume_id or auto_bds_volume.')
        if 'disk_gib' in body and 'disk' in body:
            raise APIError(400, 'invalid_request', 'Specify either disk_gib or disk, not both.')
        raw_disk = body.get('disk_gib', body.get('disk'))
        if raw_disk is None:
            disk_gib = 4 if auto_bds else 1
        else:
            if type(raw_disk) is not int or not 1 <= raw_disk <= MAX_VOLUME_GIB:
                raise APIError(400, 'invalid_volume', 'disk_gib must be an integer between 1 and 1024.')
            disk_gib = raw_disk
        choice = body.get('egress')
        if not isinstance(choice, dict) or choice.get('mode') not in ('creator', 'relay', 'offline'):
            raise APIError(400, 'egress_choice_required', '请选择网络出口')
        mode = choice['mode']
        flags = ['--egress', mode]
        fields = ['mode']
        if mode != 'offline':
            fields.append('node_id')
            if not isinstance(choice.get('node_id'), str) or not ID.fullmatch(choice['node_id']):
                raise APIError(400, 'invalid_egress', '请选择出口节点')
            flags.extend(['--egress-node', choice['node_id']])
        if mode == 'relay':
            fields.append('profile_id')
            if not isinstance(choice.get('profile_id'), str) or not ID.fullmatch(choice['profile_id']) or not choice['profile_id'].startswith('egp-'):
                raise APIError(400, 'invalid_egress', '缺少代理配置')
            flags.extend(['--egress-profile', choice['profile_id']])
        object_body(choice, fields)
        cpu, memory = vm_sizing(body, defaults=True)
        name, node = body.get('name'), body.get('node_id')
        if not isinstance(name, str) or not ID.fullmatch(name) or not isinstance(node, str) or not ID.fullmatch(node):
            raise APIError(400, 'invalid_request', '名称需以小写字母开头，仅含小写字母、数字和连字符，最多 63 字符')
        key = request_key(body)
        project = self.active_project()
        actor = self.request_actor()
        fingerprint = {
            'name': name,
            'node': node,
            'vcpu': cpu,
            'memory_mib': memory,
            'disk_gib': disk_gib,
            'egress': choice,
            'mounts': mounts,
            'security_tier': tier if send_tier else None,
            'auto_bds_volume': auto_bds,
            'volume_id': None if auto_bds else volume_id,
        }
        if toolchains:
            fingerprint['toolchains'] = True
        fp_hash = receipt_fingerprint_hash(fingerprint)
        with self.lock, self.allocation_lock():
            lab = self.lab()
            scope = (actor, 'create', None, key)
            # Capture any already-persisted volume_id before contacting the control plane.
            pre_intent = dict(self.allocation_intents(lab)).get(scope)
            pre_receipt = self.find_volume_receipt(lab, project, actor, key)
            known_volume_id = None
            for cand in (
                pre_intent.get('volume_id') if isinstance(pre_intent, dict) else None,
                pre_receipt.get('volume_id') if isinstance(pre_receipt, dict) else None,
            ):
                if valid_volume_id(cand):
                    known_volume_id = cand
                    break
            try:
                operations = lab.cli('operations') or []
                self.reconcile(lab, operations)
                if (project, actor, key) in getattr(lab, '_unpersisted_healed_keys', set()):
                    raise APIError(
                        503,
                        'persistence_failed',
                        'Previous rejection cleanup has not been persisted yet; retry once local storage recovers.',
                        volume_id=known_volume_id,
                        uncertain=False,
                        persistence_failed=True,
                    )
                intent = dict(self.allocation_intents(lab)).get(scope)
                receipt = self.find_volume_receipt(lab, project, actor, key)
                for cand in (
                    intent.get('volume_id') if isinstance(intent, dict) else None,
                    receipt.get('volume_id') if isinstance(receipt, dict) else None,
                ):
                    if valid_volume_id(cand):
                        known_volume_id = cand
                        break
                for op in operations:
                    if self.operation_key(op) == scope:
                        if (not intent or intent.get('name') != name or intent.get('node') != node or
                                intent.get('security_tier', 's1') != tier or intent.get('egress', choice) != choice or
                                intent.get('mounts', []) != mounts or
                                intent.get('toolchains', False) != toolchains or intent.get('auto_bds_volume', False) != auto_bds or
                                (not auto_bds and intent.get('volume_id') != volume_id) or
                                intent.get('disk_gib', 1) != disk_gib or
                                (intent.get('vcpu', 2), intent.get('memory_mib', 2048)) != (cpu, memory)):
                            msg = 'Request ID already used for a different operation.'
                            if known_volume_id:
                                msg = f'{msg} (volume_id: {known_volume_id})'
                            raise APIError(409, 'idempotency_conflict', msg,
                                           volume_id=known_volume_id, uncertain=False)
                        return op
            except APIError as error:
                if known_volume_id and not error.volume_id:
                    uncertain = error.uncertain or error.status >= 500
                    raise APIError(
                        error.status,
                        error.code,
                        f'{error.message} (volume_id: {known_volume_id})',
                        volume_id=known_volume_id,
                        uncertain=uncertain,
                        persistence_failed=error.persistence_failed,
                    ) from error
                raise
            except Exception as error:
                if known_volume_id:
                    raise APIError(
                        503,
                        'backend_unavailable',
                        f'Failed to inspect operations before retry. (volume_id: {known_volume_id})',
                        volume_id=known_volume_id,
                        uncertain=True,
                    ) from error
                raise
            if intent is not None:
                prior_vol = intent.get('volume_id') or (receipt.get('volume_id') if receipt else None)
                if (intent.get('name') != name or intent.get('node') != node or
                        intent.get('security_tier', 's1') != tier or intent.get('egress', choice) != choice or
                        intent.get('mounts', []) != mounts or
                        intent.get('toolchains', False) != toolchains or intent.get('auto_bds_volume', False) != auto_bds or
                        (not auto_bds and intent.get('volume_id') != volume_id) or
                        intent.get('disk_gib', 1) != disk_gib or
                        (intent.get('vcpu', 2), intent.get('memory_mib', 2048)) != (cpu, memory)):
                    raise APIError(409, 'idempotency_conflict', 'Request ID already used for different parameters.',
                                   volume_id=prior_vol, uncertain=bool(prior_vol))
                msg = 'Creation outcome is unconfirmed; inspect operations before retrying.'
                if prior_vol:
                    msg = f'{msg} (volume_id: {prior_vol})'
                raise APIError(409, 'result_unknown', msg, volume_id=prior_vol, uncertain=True)
            reused_volume_id = None
            if receipt is not None:
                if receipt.get('status') == 'creating_volume' and not valid_volume_id(receipt.get('volume_id')):
                    raise APIError(
                        409,
                        'result_unknown',
                        'Volume creation outcome is unconfirmed; inspect hbx volume ls before retrying.',
                        uncertain=True,
                    )
                if not auto_bds or not receipt_matches_fingerprint(receipt, fingerprint, fp_hash):
                    raise APIError(
                        409,
                        'idempotency_conflict',
                        f"Request ID already created volume {receipt['volume_id']} for different parameters; use a new request_id.",
                        volume_id=receipt['volume_id'],
                    )
                reused_volume_id = receipt['volume_id']
            # Wrap all pre-checks once a prior volume receipt is matched so failures never drop volume_id.
            try:
                user = getattr(self, 'user', None)
                if any(s['name'] == name and s['observed'] != 'deleted'
                       and (user is None or s.get('owner') == user['subject'])
                       for s in (lab.cli('list') or [])):
                    raise APIError(409, 'name_exists', 'Sandbox name already exists.', volume_id=reused_volume_id)
                nodes = lab.cli('nodes') or []
                chosen = next((n for n in nodes if n['id'] == node), None)
                capability = self.node_capability(chosen)
                vm_sizing(body, defaults=True, runtime=capability['runtime'])
                if (cpu, memory) != (2, 2048) and not capability.get('resource_sizing'):
                    raise APIError(409, 'resource_sizing_unavailable', SIZING_ERRORS['resource_sizing_unavailable'],
                                   volume_id=reused_volume_id)
                if volume_id or auto_bds:
                    if capability.get('bds') is not True or capability['runtime'] not in ('mac-vz', 'linux-firecracker'):
                        raise APIError(409, 'capability_mismatch', VOLUME_ERRORS['capability_mismatch'],
                                       volume_id=reused_volume_id)
                    if chosen.get('owner_kind') != 'project':
                        raise APIError(409, 'capability_mismatch', 'BDS volumes require a project-managed compute node.',
                                       volume_id=reused_volume_id)
                remote = self.remote_target(lab, chosen)
                if remote:
                    self.remote_capacity(lab, operations, chosen)
                    environment = self.remote_environment(lab, chosen, capability)
                else:
                    if capability['runtime'] != 'mac-vz' or load(lab.path / 'environment.json').get('arch') != capability['arch']:
                        raise APIError(409, 'environment_unavailable', 'Local environment image does not match target node runtime.',
                                       volume_id=reused_volume_id)
                    self.capacity(lab, operations, new_disk=True)
                    environment = lab.path / 'environment.json'
            except APIError as error:
                if reused_volume_id and not error.volume_id:
                    raise APIError(error.status, error.code, f'{error.message} (volume_id: {reused_volume_id})',
                                   volume_id=reused_volume_id, uncertain=error.uncertain) from error
                raise
            except Exception as error:
                if reused_volume_id:
                    raise APIError(503, 'backend_unavailable',
                                   f'Pre-check failed while reusing volume {reused_volume_id}. (volume_id: {reused_volume_id})',
                                   volume_id=reused_volume_id, uncertain=True) from error
                raise
            created_volume_id = reused_volume_id
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            pending_receipt = receipt
            if auto_bds and not created_volume_id:
                # Pre-persist a pending volume receipt bound to a unique attempt_id BEFORE volume create.
                # If disk write fails here, abort with zero volume creation side effects.
                vol_attempt_id = secrets.token_hex(8)
                pending_receipt = {
                    'project': project,
                    'actor': actor,
                    'idempotency_key': key,
                    'attempt_id': vol_attempt_id,
                    'fingerprint': fingerprint,
                    'fingerprint_hash': fp_hash,
                    'status': 'creating_volume',
                    'volume_id': None,
                    'updated_at': now_iso,
                    'terminal': False,
                }
                self.upsert_volume_receipt(lab, pending_receipt)
                try:
                    self.persist_manifest(lab)
                except OSError as error:
                    self.remove_volume_receipt(lab, project, actor, key)
                    raise APIError(503, 'persistence_failed',
                                   'Failed to persist volume allocation receipt before creating volume.',
                                   persistence_failed=True) from error
                prefix = name[:59].rstrip('-') if len(name) + 4 > 63 else name
                vol_name = (prefix or 'vol') + '-vol'
                try:
                    vol = lab.cli('volume', 'create', '--name', vol_name, '--size-bytes', str(disk_gib * GIB))
                except Exception as error:
                    rejection = error if isinstance(error, APIError) else parse_cli_error(str(error), volume_command=True)
                    definite_vol_reject = rejection is not None and 400 <= rejection.status < 500
                    if definite_vol_reject:
                        self.remove_volume_receipt(lab, project, actor, key)
                        vol_cleanup_ok = False
                        for _ in range(2):
                            try:
                                self.persist_manifest(lab, removed_receipt_uids={(project, actor, key, vol_attempt_id)})
                                vol_cleanup_ok = True
                                break
                            except OSError:
                                pass
                        if not vol_cleanup_ok:
                            self.record_rejected_intent(
                                lab, project, actor, key,
                                kind='volume_create', attempt_id=vol_attempt_id, volume_id=None, code=rejection.code,
                            )
                            raise APIError(
                                503,
                                'persistence_failed',
                                f'Volume creation was rejected ({rejection.code}), but cleanup state could not be persisted; retry once local storage recovers.',
                                uncertain=False,
                                persistence_failed=True,
                            ) from error
                        raise rejection from None
                    raise APIError(503, 'backend_unavailable',
                                   'Volume creation outcome is unconfirmed; inspect hbx volume ls before retrying.',
                                   uncertain=True) from error
                if not isinstance(vol, dict) or not valid_volume_id(vol.get('id')):
                    raise APIError(502, 'backend_unavailable', 'Invalid volume creation response.', uncertain=True)
                created_volume_id = vol['id']
            if created_volume_id:
                volume_id = created_volume_id
            intent_attempt_id = secrets.token_hex(8)
            intent = {'actor': actor, 'egress': choice, 'name': name, 'node': node, 'idempotency_key': key,
                      'vcpu': cpu, 'memory_mib': memory, 'attempt_id': intent_attempt_id,
                      'pre_operation': True, 'dispatch_state': 'dispatched'}
            intent_uid_val = self.intent_uid(intent, 'create')
            if toolchains:
                intent['toolchains'] = True
            if disk_gib != 1:
                intent['disk_gib'] = disk_gib
            if auto_bds:
                intent['auto_bds_volume'] = True
            if volume_id:
                intent['volume_id'] = volume_id
            if send_tier:
                intent['security_tier'] = tier
            if mounts:
                intent['mounts'] = mounts
            intent_added = False
            submitted = False
            try:
                if created_volume_id and pending_receipt is not None:
                    pending_receipt['volume_id'] = created_volume_id
                    pending_receipt['status'] = 'created'
                    pending_receipt['updated_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    self.upsert_volume_receipt(lab, pending_receipt)
                lab.data.setdefault('create_intents', []).append(intent)
                intent_added = True
                try:
                    self.persist_manifest(lab)  # Before POST; a lost response must not orphan compute.
                except OSError as persist_err:
                    lab.data['create_intents'] = [
                        item for item in lab.data.get('create_intents', [])
                        if self.intent_uid(item, 'create') != intent_uid_val
                    ]
                    intent_added = False
                    if created_volume_id:
                        raise APIError(
                            503,
                            'persistence_failed',
                            f'Created volume {created_volume_id}, but failed to persist allocation state; inspect hbx volume ls before retrying. (volume_id: {created_volume_id})',
                            volume_id=created_volume_id,
                            uncertain=True,
                            persistence_failed=True,
                        ) from persist_err
                    raise
                if mounts or send_tier:
                    # CLI flags cannot express optional mounts or per-mount write policy.
                    policy = {'egress_mode': 'disabled', 'allow_public_internet': False}
                    if mode != 'offline':
                        policy.update(egress_mode=mode, egress_node_id=choice['node_id'], proxy_public_web=True)
                    if mode == 'relay':
                        policy['egress_profile_id'] = choice['profile_id']
                    payload = {'name': name, 'node_id': node, 'runtime': capability['runtime'],
                               'environment': load(environment), 'network_policy': policy, 'mounts': mounts,
                               'resources': {'vcpu': cpu, 'memory_mib': memory, 'disk_gib': disk_gib}}
                    if toolchains:
                        payload['toolchains'] = True
                    if volume_id:
                        payload['volume_id'] = volume_id
                    if send_tier:
                        payload['security_tier'] = tier
                    _, op = self.control_request('POST', '/v1/sandboxes', payload, key)
                else:
                    cli_args = ['create', name, *flags, '--no-wait', '--node', node, '--runtime', capability['runtime'],
                                '--environment', str(environment), '--cpu', str(cpu),
                                '--memory', str(memory), '--disk', str(disk_gib), '--idempotency-key', key]
                    if toolchains:
                        cli_args.append('--toolchains')
                    if volume_id:
                        cli_args.extend(['--volume', volume_id])
                    op = lab.cli(*cli_args)
                submitted = True
                for item in lab.data.get('create_intents', []):
                    if self.intent_uid(item, 'create') == intent_uid_val:
                        item.pop('pre_operation', None)
                        item['dispatch_state'] = 'acknowledged'
                        if isinstance(op, dict) and op.get('id'):
                            item['operation_id'] = op['id']
                        if isinstance(op, dict) and op.get('state'):
                            item['operation_state'] = op['state']
                        if isinstance(op, dict) and op.get('sandbox_id'):
                            item['sandbox_id'] = op['sandbox_id']
                if created_volume_id and pending_receipt is not None:
                    op_state = op.get('state') if isinstance(op, dict) else None
                    if op_state in FINAL_OPERATION_STATES:
                        pending_receipt['status'] = 'succeeded'
                        pending_receipt['terminal'] = True
                    else:
                        pending_receipt['status'] = 'submitted'
                        pending_receipt['terminal'] = False
                    pending_receipt['updated_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    self.upsert_volume_receipt(lab, pending_receipt)
                self.reconcile(lab, [op])
                if op['sandbox_id'] not in lab.data['sandboxes']:
                    lab.data['sandboxes'].append(op['sandbox_id'])
                self.persist_manifest(lab)
                return op
            except Exception as error:
                rejection = error if isinstance(error, APIError) else (
                    parse_cli_error(str(error), volume_command=False) or sizing_cli_error(str(error))
                )
                definite = (
                    not submitted
                    and rejection is not None
                    and (rejection.status in (400, 401, 403, 404, 409, 422, 429)
                         or rejection.code in ('control_auth_expired', 'kek_not_configured'))
                )
                if definite and intent_added:
                    lab.data['create_intents'] = [
                        item for item in lab.data.get('create_intents', [])
                        if self.intent_uid(item, 'create') != intent_uid_val
                    ]
                    if created_volume_id and pending_receipt is not None:
                        pending_receipt['status'] = 'rejected'
                        pending_receipt['updated_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                        self.upsert_volume_receipt(lab, pending_receipt)
                    cleanup_ok = False
                    for _ in range(2):
                        try:
                            self.persist_manifest(lab, removed_intent_uids={intent_uid_val})
                            cleanup_ok = True
                            break
                        except OSError:
                            pass
                    if not cleanup_ok:
                        # Record definite rejection bound to attempt_id so reconcile self-heals only this attempt.
                        self.record_rejected_intent(
                            lab, project, actor, key,
                            kind='sandbox_create', attempt_id=intent_attempt_id,
                            volume_id=created_volume_id, code=rejection.code,
                        )
                        msg = (f'Sandbox creation was rejected ({rejection.code}), but cleanup state could not be persisted; '
                               'retry once local storage recovers.')
                        if created_volume_id:
                            msg = f'{msg} (volume_id: {created_volume_id})'
                        raise APIError(503, 'persistence_failed', msg,
                                       volume_id=created_volume_id, uncertain=False,
                                       persistence_failed=True) from error
                    if created_volume_id:
                        raise APIError(rejection.status, rejection.code,
                                       f'{rejection.message} (volume_id: {created_volume_id})',
                                       volume_id=created_volume_id, uncertain=False) from error
                    if rejection is not error:
                        raise rejection from error
                    raise
                if created_volume_id:
                    if isinstance(error, APIError) and error.volume_id == created_volume_id:
                        raise
                    status = rejection.status if (rejection and not submitted) else 503
                    code = rejection.code if (rejection and not submitted) else 'backend_unavailable'
                    msg = (rejection.message if (rejection and not submitted)
                           else 'Sandbox creation outcome is unconfirmed; inspect operations and volume state before reusing or deleting.')
                    raise APIError(status, code, f'{msg} (volume_id: {created_volume_id})',
                                   volume_id=created_volume_id, uncertain=True) from error
                raise

    def allocation_lock(self):
        directory = lab_state_dir(ROOT)
        directory.mkdir(exist_ok=True, mode=0o700)
        # Context-managed advisory lock shared by local console processes.
        class Lock:
            def __enter__(self):
                self.fd = os.open(directory / 'console-allocation.lock', os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(self.fd, fcntl.LOCK_EX)
            def __exit__(self, *args):
                os.close(self.fd)
        return Lock()

    def action(self, ident, action, body):
        if action == 'resize':
            object_body(body, ('request_id', 'expected_revision', 'vcpu', 'memory_mib'))
            key = request_key(body)
            revision = body.get('expected_revision')
            if type(revision) is not int or not 1 <= revision < 2**63 - 1:
                raise APIError(400, 'invalid_request', '请刷新实例后重试。')
            with self.lock, self.allocation_lock():
                lab = self.lab()
                sandbox = self.owned(lab, ident, 'delete')
                if sandbox.get('access_revoked'):
                    raise APIError(403, 'access_revoked', SIZING_ERRORS['access_revoked'])
                cpu, memory = vm_sizing(body, runtime=sandbox.get('runtime'))
                try:
                    return lab.cli('resize', ident, '--cpu', str(cpu), '--memory', str(memory),
                                   '--revision', str(revision), '--idempotency-key', key)
                except RuntimeError as error:
                    rejection = sizing_cli_error(str(error))
                    if rejection:
                        raise rejection from error
                    raise
        object_body(body, ('request_id',))
        key = request_key(body)
        if action not in ('start', 'stop'):
            raise APIError(400, 'invalid_action', '只支持正常启动与停止')
        with self.lock, self.allocation_lock():
            lab = self.lab()
            sandbox = self.owned(lab, ident, 'manage')
            ops = lab.cli('operations') or []
            self.reconcile(lab, ops)
            scope = (self.request_actor(), action, ident, key)
            for op in ops:
                actor, previous_action, target, previous_key = self.operation_key(op)
                if (actor, target, previous_key) == (scope[0], ident, key):
                    if previous_action == action:
                        return op
                    raise APIError(409, 'idempotency_conflict', '该请求 ID 已用于其他操作')
            if any(o['sandbox_id'] == ident and o['state'] in ACTIVE for o in ops):
                raise APIError(409, 'operation_pending', '实例还有未完成或待核对的操作')
            if action == 'start':
                if scope in dict(self.allocation_intents(lab)):
                    raise APIError(409, 'result_unknown', '启动结果待核对，请刷新操作记录，不要重发')
                if sandbox['observed'] != 'stopped':
                    raise APIError(409, 'invalid_state', '只有已停止的实例可启动')
                if sandbox['node_id'] in self.local_node_ids(lab):
                    self.capacity(lab, ops, new_disk=False)
                else:
                    chosen = next((n for n in (lab.cli('nodes') or []) if n['id'] == sandbox['node_id']), None)
                    if not chosen:
                        raise APIError(409, 'node_unavailable', '目标节点不在当前目录中')
                    self.remote_target(lab, chosen, sandbox)
                    self.remote_capacity(lab, ops, chosen)
                start_attempt_id = secrets.token_hex(8)
                start_intent = {
                    'actor': self.request_actor(), 'sandbox_id': ident, 'idempotency_key': key,
                    'attempt_id': start_attempt_id, 'pre_operation': True, 'dispatch_state': 'dispatched',
                }
                start_uid = self.intent_uid(start_intent, 'start')
                lab.data.setdefault('start_intents', []).append(start_intent)
                self.persist_manifest(lab)
                try:
                    op = lab.cli(action, ident, '--no-wait', '--idempotency-key', key)
                except Exception as error:
                    rejection = error if isinstance(error, APIError) else (
                        parse_cli_error(str(error), volume_command=False) or sizing_cli_error(str(error))
                    )
                    definite = (
                        rejection is not None
                        and (rejection.status in (400, 401, 403, 404, 409, 422, 429)
                             or rejection.code in ('control_auth_expired', 'kek_not_configured'))
                    )
                    if definite:
                        lab.data['start_intents'] = [
                            item for item in lab.data.get('start_intents', [])
                            if self.intent_uid(item, 'start') != start_uid
                        ]
                        cleanup_ok = False
                        for _ in range(2):
                            try:
                                self.persist_manifest(lab, removed_intent_uids={start_uid})
                                cleanup_ok = True
                                break
                            except OSError:
                                pass
                        if not cleanup_ok:
                            self.record_rejected_intent(
                                lab, self.active_project(), self.request_actor(), key,
                                kind='sandbox_start', attempt_id=start_attempt_id, code=rejection.code,
                            )
                            raise APIError(
                                503,
                                'persistence_failed',
                                f'Sandbox start was rejected ({rejection.code}), but cleanup state could not be persisted; retry once local storage recovers.',
                                uncertain=False,
                                persistence_failed=True,
                            ) from error
                        if rejection is not error:
                            raise rejection from error
                    raise
                for item in lab.data.get('start_intents', []):
                    if self.intent_uid(item, 'start') == start_uid:
                        item.pop('pre_operation', None)
                        item['dispatch_state'] = 'acknowledged'
                        if isinstance(op, dict) and op.get('id'):
                            item['operation_id'] = op['id']
                        if isinstance(op, dict) and op.get('state'):
                            item['operation_state'] = op['state']
                if isinstance(op, dict) and op.get('sandbox_id'):
                    self.reconcile(lab, [op])
                self.persist_manifest(lab)
                return op
            elif sandbox['observed'] != 'running':
                raise APIError(409, 'invalid_state', '只有运行中的实例可停止')
            return lab.cli(action, ident, '--no-wait', '--idempotency-key', key)

    def guest_exec(self, ident, argv):
        lab = self.lab()
        sandbox = self.owned(lab, ident, 'use')
        if sandbox['observed'] != 'running' or sandbox['readiness'] != 'ready':
            raise APIError(409, 'not_ready', '实例未就绪，不能执行命令或探测挂载')
        if not self.exec_slots.acquire(blocking=False):
            raise APIError(429, 'exec_busy', '已有两个命令在执行，请稍后再试')
        try:
            command = [str(ROOT / 'bin/hbx'), '--config', str(self.client_config(lab)),
                       '--json', 'exec', ident, '--timeout', '60s', '--', *argv]
            try:
                p = subprocess.run(command, capture_output=True, text=True, timeout=75)
            except subprocess.TimeoutExpired:
                return {'state': 'unknown', 'exit_code': -1, 'stdout': '', 'stderr': '',
                        'error': '连接超时，执行结果未知。请先检查实际结果，不要自动重跑。'}
            try:
                result = json.loads(p.stdout)
                if not isinstance(result, dict) or 'state' not in result:
                    raise ValueError('no execution result')
            except (ValueError, TypeError):
                return {'state': 'unknown', 'exit_code': -1, 'stdout': '', 'stderr': '',
                        'error': '未收到完整执行结果。请检查实例与连接状态，不要自动重跑。'}
            truncated = False
            for field in ('stdout', 'stderr'):
                raw = base64.b64decode(result.get(field) or '', validate=True)
                truncated |= len(raw) > 65536
                result[field] = raw[:65536].decode('utf-8', errors='replace')
            result['truncated'] = truncated
            return result
        finally:
            self.exec_slots.release()

    def execute(self, ident, body):
        object_body(body, ('command',))
        command = body.get('command')
        if not isinstance(command, str) or not command.strip() or len(command.encode()) > 8192 or '\x00' in command:
            raise APIError(400, 'invalid_command', '请输入不超过 8 KiB 的命令')
        # Shell parsing occurs ONLY inside the guest. No host shell is invoked.
        return self.guest_exec(ident, ['sh', '-lc', command])

    def validate_terminal(self, original):
        current = self.owned(self.lab(), original['id'], 'use')
        if (current.get('observed') != 'running' or current.get('readiness') != 'ready'
                or current.get('access_revoked') or any(current.get(k) != original.get(k)
                                                      for k in ('generation', 'boot_id', 'node_id'))):
            raise APIError(409, 'terminal_invalidated', '实例状态或授权已变化')

    def terminal(self, ident, body):
        object_body(body, ('cols', 'rows'))
        cols, rows = dimensions(body)
        lab = self.lab()
        sandbox = self.owned(lab, ident, 'use')
        self.validate_terminal(sandbox)
        command = [str(ROOT / 'bin/hbx'), '--config', str(self.client_config(lab)),
                   'terminal', ident, '--cols', str(cols), '--rows', str(rows)]
        return self.terminals.create(sandbox, command)

    def files(self, ident, body):
        object_body(body, ('path', 'action'))
        path, action = body.get('path', '/workspace'), body.get('action', 'list')
        if (not isinstance(path, str) or len(path.encode()) > 2048 or '\x00' in path
                or '..' in path.split('/') or not any(path == r or path.startswith(r + '/')
                                                      for r in ('/workspace', '/data'))):
            raise APIError(400, 'path_denied', '只允许浏览 /workspace 和 /data，不允许路径穿越')
        if action not in ('list', 'read'):
            raise APIError(400, 'invalid_action', '只支持目录浏览与文本预览')
        result = self.guest_exec(ident, ['python3', '-c', FILES_SCRIPT, path, action])
        if result['state'] != 'completed' or result['exit_code'] != 0 or result.get('truncated'):
            raise APIError(503, 'files_unavailable', '未取得完整文件结果，请检查实例连接')
        value = json.loads(result['stdout'])
        if value.get('error'):
            messages = {'not_found': '路径不存在', 'not_directory': '路径不是目录',
                        'permission_denied': '当前 guest 用户无权读取',
                        'unsafe_or_unsupported_path': '不支持符号链接、特殊文件或不安全路径'}
            raise APIError(404 if value['error'] == 'not_found' else 400,
                           value['error'], messages.get(value['error'], '路径不允许访问'))
        return value

    def mounts(self, ident):
        sandbox = self.owned(self.lab(), ident, 'use')
        stamp = {'sampled_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 'generation': sandbox.get('generation'), 'boot_id': sandbox.get('boot_id', '')}
        declarations = {m['target']: m for m in sandbox.get('mounts', [])}
        declarations.setdefault('/workspace', {'target': '/workspace', 'required': True, 'dataset': ''})
        script = """import json,re,os,sys
targets=set(json.loads(sys.argv[1]))
out=[]
def unescape(s): return re.sub(r'\\\\([0-7]{3})',lambda m: chr(int(m[1],8)),s)
for line in open('/proc/self/mountinfo'):
 left,right=line.rstrip().split(' - ',1); a=left.split(); b=right.split()
 if unescape(a[4]) in targets:
  ro='ro' in a[5].split(',') or (len(b)>2 and 'ro' in b[2].split(','))
  item=dict(target=unescape(a[4]),filesystem=b[0],options='ro' if ro else 'rw',accessible=False)
  try:
   fs=os.statvfs(item['target']); item['accessible']=os.access(item['target'],os.R_OK|os.X_OK)
   item['total_bytes']=fs.f_blocks*fs.f_frsize; item['available_bytes']=fs.f_bavail*fs.f_frsize
  except OSError: pass
  out.append(item)
print(json.dumps(dict(mounts=out,boot_id=open('/proc/sys/kernel/random/boot_id').read().strip())))
"""
        result = self.guest_exec(ident, ['python3', '-c', script, json.dumps(list(declarations))])
        unknown = {**stamp, 'state': 'unknown', 'exit_code': -1, 'mounts': [], 'healthy': False,
                   'error': 'Storage probe did not complete.'}
        if result['state'] != 'completed' or result['exit_code'] != 0 or result.get('truncated'):
            return unknown
        try:
            probe = json.loads(result.get('stdout'))
        except (TypeError, ValueError, RecursionError):
            return unknown
        if not isinstance(probe, dict) or not isinstance(probe.get('mounts'), list):
            return unknown
        actual = {}
        for item in probe['mounts']:
            if (not isinstance(item, dict) or not isinstance(item.get('target'), str)
                    or not isinstance(item.get('options'), str) or not isinstance(item.get('filesystem'), str)
                    or not isinstance(item.get('accessible'), bool)):
                return unknown
            # Keep the last record for a covered mount, matching the path probed by statvfs.
            actual[item['target']] = item
        current = self.owned(self.lab(), ident, 'use')
        if (any(current.get(k) != sandbox.get(k) for k in ('generation', 'boot_id', 'node_id'))
                or current.get('observed') != 'running' or current.get('readiness') != 'ready'
                or probe.get('boot_id') != sandbox.get('boot_id')):
            return {**stamp, 'state': 'unknown', 'exit_code': -1, 'mounts': [], 'healthy': False,
                    'error': '检查期间实例状态发生变化，请重新检查挂载。'}
        rows = []
        for item in actual.values():
            if item['target'] not in declarations:
                continue
            declaration = declarations.pop(item['target'], {})
            measured = {k: item[k] for k in ('target', 'filesystem', 'accessible', 'total_bytes', 'available_bytes')
                        if k in item}
            rows.append({**measured, 'mounted': True, 'dataset': declaration.get('dataset', ''),
                         'required': declaration.get('required', False),
                         'read_only': 'ro' in item['options'].split(',')})
        for target, declaration in declarations.items():
            rows.append({'target': target, 'filesystem': '', 'source': '', 'options': '',
                         'mounted': False, **declaration})
        return {'state': 'completed', 'exit_code': 0, 'mounts': rows, **stamp,
                'healthy': all(row['mounted'] and row.get('accessible', False)
                               for row in rows if row.get('required'))}


class Handler(BaseHTTPRequestHandler):
    server_version = 'HybridConsole'

    def log_message(self, *args):
        pass  # Never log credentials, commands, output or bootstrap token.

    def respond(self, status, value, content_type='application/json; charset=utf-8', cookie=None, location=None):
        raw = json.dumps(value, ensure_ascii=False).encode() if isinstance(value, (dict, list)) else value
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if self.path.partition('?')[0] in ('/login', '/login/', '/console', '/console/', '/console/index.html'):
            self.send_header('X-Robots-Tag', 'noindex, nofollow')
        if location:
            self.send_header('Location', location)
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(raw)

    def identity(self):
        c = self.server.console
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get('Cookie', ''))
        except http.cookies.CookieError:
            pass
        token = jar.get('sbx_console')
        if (not token or not secrets.compare_digest(token.value, c.session_token)
                or time.monotonic() - c.created > 8 * 3600):
            raise APIError(401, 'session_required', '请用本地启动命令生成的控制台链接登录')

    def validate_origin(self, required=False):
        origin = self.headers.get('Origin')
        if (required or origin is not None) and origin != self.server.origin:
            raise APIError(403, 'origin_denied', '请求来源不匹配')
        if self.headers.get('Sec-Fetch-Site') == 'cross-site':
            raise APIError(403, 'origin_denied', '不接受跨站请求')

    def body(self, limit=MAX_BODY):
        if (self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Type', [])) != 1
                or self.headers.get_content_type() != 'application/json'):
            raise APIError(415, 'json_required', '请求必须是 JSON')
        try:
            length, = self.headers.get_all('Content-Length', [])
            size = int(length)
            if size <= 0:
                raise ValueError
        except ValueError:
            raise APIError(400, 'invalid_length', '需要有效的请求长度')
        if size > limit:
            raise APIError(413, 'body_too_large', '请求超过限制')
        self.connection.settimeout(5)
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise APIError(400, 'invalid_json', '请求不完整')
        try:
            value = json.loads(raw, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            raise APIError(400, 'invalid_json', 'JSON 无效')
        if not isinstance(value, dict):
            raise APIError(400, 'invalid_request', '需要 JSON 对象')
        return value

    def dispatch(self):
        try:
            post = self.command == 'POST'
            if self.headers.get('Host') != self.server.host:
                raise APIError(403, 'host_denied', 'Host 不匹配')
            sso = getattr(self.server, 'sso', None)
            if sso and post and self.path == '/internal/session/close':
                sso.close_request(self.headers)
                return self.respond(200, {'closed': True})
            delete = self.command == 'DELETE'
            put = self.command == 'PUT'
            self.validate_origin(required=post or delete or put)
            parsed = urlsplit(self.path)
            path = parsed.path
            if (delete or path.startswith('/api/storage-') or path == '/api/volumes' or path.startswith('/api/volumes/')) and self.path != path:
                raise APIError(400, 'invalid_path', 'Invalid request path.')
            if put and not path.startswith('/api/storage-secrets/'):
                raise APIError(404, 'not_found', 'Unknown route.')
            if delete and not (path.startswith('/api/storage-profiles/') or path.startswith('/api/volumes/')):
                raise APIError(404, 'not_found', 'Unknown route.')
            if not post and getattr(sso, 'public_site_url', None):
                if path in ('/', '/index.html'):
                    return self.respond(301, b'', 'text/plain; charset=utf-8', location=sso.public_site_url)
                if path == '/robots.txt':
                    return self.respond(200, b'User-agent: *\nDisallow: /\n', 'text/plain; charset=utf-8')
            asset = static_asset(path, bool(sso))
            event_route = re.fullmatch(r'/api/terminals/(term-[a-f0-9]{32})/events', path)
            if parsed.query and (post or not (event_route or asset)):
                raise APIError(400, 'invalid_path', '不支持查询参数')
            c = self.server.console
            if not post and asset:
                return self.respond(200, asset.read_bytes(), CONTENT_TYPES[asset.suffix])
            if not path.startswith('/api/'):
                return self.respond(404, {'error': {'code': 'not_found', 'message': '页面不存在'}})
            if sso:
                if post and path == '/api/session':
                    raise APIError(405, 'sso_required', '请使用企业 SSO 登录')
                c = sso.authenticate(self.headers)
            if not sso and post and path == '/api/session':
                body = object_body(self.body(), ('token',))
                token = body.get('token')
                with c.lock:
                    if c.bootstrap_used or not isinstance(token, str) or not secrets.compare_digest(token, c.bootstrap_token):
                        raise APIError(401, 'invalid_token', '登录链接已使用或无效，请重新生成')
                    c.bootstrap_used = True
                return self.respond(200, {'csrf': c.csrf, 'preview_enabled': False}, cookie='sbx_console=' + c.session_token + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800')
            if not sso:
                self.identity()
            if post or delete or put:
                if not secrets.compare_digest(self.headers.get('X-CSRF-Token', ''), c.csrf):
                    raise APIError(403, 'csrf_denied', 'CSRF validation failed.')
            if path.startswith('/api/storage-'):
                route = re.fullmatch(r'/api/storage-(plugins|secrets|profiles)(?:/([a-z][a-z0-9-]{0,62}))?', path)
                if (not route or (route[1] == 'secrets' and route[2] and not put)
                        or (route[1] == 'plugins' and (route[2] or post))):
                    raise APIError(404, 'not_found', 'Unknown storage route.')
                if post and route[2]:
                    raise APIError(405, 'method', 'Unsupported method.')
                if self.headers.get_all('X-HBX-Project', [c.active_project()]) != [c.active_project()]:
                    raise APIError(409, 'workspace_changed', 'Workspace changed.')
                if not (post or put) and (self.headers.get('Transfer-Encoding') is not None or
                                          self.headers.get_all('Content-Length', ['0']) != ['0']):
                    raise APIError(400, 'invalid_request', 'Unexpected request body.')
                body = self.body(MAX_STORAGE_BODY) if post or put else None
                return self.respond(*c.storage(self.command, *route.groups(), body))
            if path == '/api/volumes' or path.startswith('/api/volumes/'):
                if self.headers.get_all('X-HBX-Project', [c.active_project()]) != [c.active_project()]:
                    raise APIError(409, 'workspace_changed', 'Workspace changed.')
                if path == '/api/volumes':
                    if self.command == 'GET':
                        if (self.headers.get('Transfer-Encoding') is not None or
                                self.headers.get_all('Content-Length', ['0']) != ['0']):
                            raise APIError(400, 'invalid_request', 'Unexpected request body.')
                        return self.respond(200, c.list_volumes())
                    if post:
                        return self.respond(201, c.create_volume(self.body(MAX_STORAGE_BODY)))
                    raise APIError(405, 'method', 'Unsupported method.')
                vol_route = re.fullmatch(r'/api/volumes/(vol-[a-z0-9-]{1,59})(?:/(recover-fence))?', path)
                if not vol_route:
                    raise APIError(400, 'invalid_volume', 'Invalid volume ID or route.')
                vol_id, vol_action = vol_route.groups()
                if vol_action == 'recover-fence':
                    if not post:
                        raise APIError(405, 'method', 'POST required.')
                    return self.respond(200, c.recover_volume_fence(vol_id, self.body(MAX_STORAGE_BODY)))
                if delete:
                    if (self.headers.get('Transfer-Encoding') is not None or
                            self.headers.get_all('Content-Length', ['0']) != ['0']):
                        raise APIError(400, 'invalid_request', 'Unexpected request body.')
                    return self.respond(200, c.delete_volume(vol_id))
                raise APIError(405, 'method', 'Unsupported method.')
            sharing_route = re.fullmatch(r'/api/sandboxes/([a-z][a-z0-9-]{0,62})/shares(/revoke)?', path)
            if not post:
                if path == '/api/session':
                    return self.respond(200, {'csrf': c.csrf, 'preview_enabled': False, **({'user': c.user, 'mode': 'sso'} if sso else {})})
                if path == '/api/egress/nodes':
                    return self.respond(200, c.lab().cli('egress', 'nodes') or [])
                if path == '/api/state':
                    return self.respond(200, c.snapshot())
                if path == '/api/admin/limits':
                    return self.respond(200, c.admin_limits())
                if path == '/api/members':
                    return self.respond(200, c.members())
                if sharing_route:
                    if sharing_route[2]:
                        raise APIError(405, 'post_required', '撤销共享需要 POST 请求')
                    return self.respond(200, c.shares(sharing_route[1]))
                if event_route:
                    query = parse_qs(parsed.query, keep_blank_values=True)
                    if set(query) != {'cursor'} or len(query['cursor']) != 1 or not re.fullmatch(r'[0-9]{1,12}', query['cursor'][0]):
                        raise APIError(400, 'invalid_cursor', '需要有效的终端游标')
                    return self.respond(200, c.terminals.poll(event_route[1], int(query['cursor'][0])))
                raise APIError(404, 'not_found', '接口不存在')
            body = self.body()
            if sharing_route:
                return self.respond(200, c.shares(sharing_route[1], body, revoke=bool(sharing_route[2])))
            if path == '/api/admin/limits':
                return self.respond(200, c.admin_limits(body))
            if path == '/api/egress/profiles':
                return self.respond(201, c.egress_profile(body))
            if path == '/api/operations/reconcile':
                if self.headers.get_all('X-HBX-Project', [c.active_project()]) != [c.active_project()]:
                    raise APIError(409, 'workspace_changed', 'Workspace changed.')
                return self.respond(200, c.reconcile_operation(body))
            if path == '/api/sandboxes':
                if self.headers.get_all('X-HBX-Project', [c.active_project()]) != [c.active_project()]:
                    raise APIError(409, 'workspace_changed', 'Workspace changed.')
                return self.respond(202, c.create(body))
            terminal_route = re.fullmatch(r'/api/terminals/(term-[a-f0-9]{32})/(input|resize|close)', path)
            if terminal_route:
                ident, action = terminal_route.groups()
                object_body(body, {'input': ('data',), 'resize': ('cols', 'rows'), 'close': ()}[action])
                value = c.terminals.close(ident) if action == 'close' else getattr(c.terminals, action)(ident, body)
                return self.respond(200, value)
            match = re.fullmatch(r'/api/sandboxes/([a-z][a-z0-9-]{0,62})/(start|stop|resize|exec|mounts|terminal|files)', path)
            if not match:
                raise APIError(404, 'not_found', '接口不存在')
            ident, action = match.groups()
            if action in ('start', 'stop', 'resize'):
                return self.respond(202, c.action(ident, action, body))
            if action == 'exec':
                return self.respond(200, c.execute(ident, body))
            if action == 'terminal':
                return self.respond(201, c.terminal(ident, body))
            if action == 'files':
                return self.respond(200, c.files(ident, body))
            object_body(body, ())
            return self.respond(200, c.mounts(ident))
        except (APIError, TerminalError) as error:
            err_body = {'code': error.code, 'message': error.message}
            vol_id = getattr(error, 'volume_id', None)
            uncertain = getattr(error, 'uncertain', False)
            persistence_failed = getattr(error, 'persistence_failed', False)
            payload = {'error': err_body}
            if vol_id:
                err_body['volume_id'] = vol_id
                payload['volume_id'] = vol_id
            if uncertain:
                err_body['uncertain'] = True
                payload['uncertain'] = True
            if persistence_failed:
                err_body['persistence_failed'] = True
                payload['persistence_failed'] = True
            self.respond(error.status, payload)
        except (BrokenPipeError, ConnectionResetError):
            pass  # A disconnected execution is not retried.
        except Exception as error:
            message = str(error)
            auth = '401' in message or 'unauthorized' in message.lower() or 'invalid_token' in message
            self.respond(503, {'error': {'code': 'control_auth_expired' if auth else 'backend_unavailable',
                         'message': CONTROL_AUTH_EXPIRED if auth else
                         '后端请求未完成，请查看实例与操作记录；不要重复提交结果未知的操作'}})

    do_GET = do_POST = do_DELETE = do_PUT = dispatch


def make_server(console, port=0):
    class Server(ThreadingHTTPServer):
        def server_close(self):
            console.shutdown()
            super().server_close()
    server = Server(('127.0.0.1', port), Handler)
    server.daemon_threads = False
    server.console = console
    server.origin = 'http://127.0.0.1:' + str(server.server_port)
    server.host = urlsplit(server.origin).netloc
    if getattr(console, 'sso_mode', False):
        server.sso = console
        server.origin = console.config['public_origin']
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('start', 'serve', 'stop', 'status'))
    parser.add_argument('--state', type=Path, default=Path('/private/tmp/hybridbox-demo'))
    parser.add_argument('--port', type=int, default=4180)
    parser.add_argument('--sso-config', type=Path, help='Private enterprise bridge configuration')
    args = parser.parse_args()
    lab = Lab(args.state)
    if not lab.data:
        raise RuntimeError('Start the demo lab first')
    access = lab.path / 'console-access.json'
    if args.command == 'stop':
        lab.stop('console')
        print(json.dumps({'status': 'stopped', 'vm_status': 'unchanged'}))
        return
    if args.command == 'status':
        print(json.dumps({'running': lab.alive('console'), 'access_file': str(access)}))
        return
    if args.command == 'start':
        if lab.alive('console'):
            print(json.dumps({'status': 'running', 'access_file': str(access)}))
            return
        if access.exists():
            access.unlink()
        argv = [sys.executable, Path(__file__).resolve(), 'serve', '--state', lab.path, '--port', str(args.port)]
        if args.sso_config:
            argv += ['--sso-config', str(args.sso_config.resolve())]
        lab.start('console', argv)
        deadline = time.monotonic() + 10
        while not access.exists() and time.monotonic() < deadline and lab.alive('console'):
            time.sleep(.1)
        if not access.exists():
            raise RuntimeError('Console did not start; inspect private console.log')
        print(json.dumps({'status': 'started', 'url': load(access)['url'], 'access_file': str(access)}))
        return
    if args.sso_config:
        from console_sso import SSOConsole
        console = SSOConsole(lab.path, args.sso_config)
    else:
        console = Console(lab.path)
    server = make_server(console, args.port)
    save(access, {'url': server.origin + ('/console/' if args.sso_config else '/console/#' + console.bootstrap_token), 'origin': server.origin,
                  'created_at': datetime.datetime.now(datetime.timezone.utc).isoformat()})
    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        print('console:', error, file=sys.stderr)
        sys.exit(1)
