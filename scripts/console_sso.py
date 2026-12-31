"""Enterprise bridge: trusted gateway headers, verified user tokens, isolated CLI sessions."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from console import APIError, Console, parse_cli_error, sizing_cli_error
from dev import Lab, ROOT, load, save

PROJECT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
# Up to 256 live gateway sessions plus the previous, draining bearer generation.
MAX_BRIDGE_SESSIONS = 512
SESSION = re.compile(r'^[A-Za-z0-9_-]{24,128}$')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class UserLab(Lab):
    def __init__(self, state, config):
        super().__init__(state)
        self.client_config = config

    def cli(self, *args, stdin=None, json_output=True, timeout=600):
        command = [str(ROOT / 'bin/hbx'), '--config', str(self.client_config)]
        if json_output:
            command += ['--json']
        result = subprocess.run(command + list(args), input=stdin, text=True,
                                capture_output=True, timeout=timeout)
        if result.returncode:
            # Do not echo stderr: external services may include token-bearing details.
            if args and args[0] in ('create', 'resize', 'start', 'egress', 'volume'):
                parsed = parse_cli_error(result.stderr, volume_command=(args[0] == 'volume')) or sizing_cli_error(result.stderr)
                if parsed:
                    raise parsed
            if '(401 ' in result.stderr:
                raise APIError(401, 'session_required', '企业登录已失效，请重新登录')
            if '(403 ' in result.stderr:
                raise APIError(403, 'forbidden', '当前企业身份无权执行此操作')
            if args[:2] == ('egress', 'profile') and any(
                    hint in result.stderr for hint in ('invalid private upstream configuration', 'invalid proxy input')):
                raise APIError(400, 'invalid_proxy', '代理地址不可用，请检查协议、端口与认证设置')
            raise APIError(503, 'backend_unavailable', '控制面请求未完成，请检查操作记录')
        return json.loads(result.stdout) if json_output else result.stdout


class UserConsole(Console):
    def __init__(self, manager, ident, token, csrf, user, expires):
        super().__init__(manager.project_state(user['project']))
        self.isolated_project = manager.multi_tenant
        self.manager, self.user, self.expires = manager, user, expires
        self.token = token
        self.csrf = csrf
        self.lock = manager.resource_lock
        self.closed = False
        # An in-flight command from another workspace must never resolve its
        # config path to credentials for the newly selected project.
        key = ident + '\0' + user['project']
        directory = manager.sessions_path / hashlib.sha256(key.encode()).hexdigest()
        directory.mkdir(mode=0o700)
        self.config_path = directory / 'client.json'
        cfg = manager.config
        save(self.config_path, {'url': cfg['control_url'], 'ca_file': cfg['control_ca_file'],
                               'token': token, 'issuer': cfg['issuer'], 'client_id': cfg['client_id'],
                               'project': user['project']})
        self.terminals.expired = lambda: self.closed or time.time() >= self.expires

    def lab(self):
        return UserLab(self.state, self.config_path)

    def client_config(self, lab):
        return self.config_path

    def project_catalog(self, lab, catalog=None):
        if catalog is None:
            catalog = lab.cli('list') or []
        # The control API authorizes every list and mutation with this user's token.
        # Do not narrow an owner's project directory to the old demo manifest.
        return [s for s in catalog if
                (isinstance(s.get('access'), dict) and s['access'].get('view') is True)
                or ('access' not in s and
                    (self.user['role'] == 'owner' or s.get('owner') == self.user['subject']))]

    def can_manage_limits(self):
        return self.user['role'] == 'owner'

    def require_write(self):
        if self.user['role'] not in ('owner', 'operator'):
            raise APIError(403, 'forbidden', '当前角色只有查看权限')

    def egress_profile(self, body):
        self.require_write()
        return super().egress_profile(body)

    def create_volume(self, body):
        self.require_write()
        return super().create_volume(body)

    def delete_volume(self, volume_id):
        self.require_write()
        return super().delete_volume(volume_id)

    def recover_volume_fence(self, volume_id, body):
        self.require_write()
        return super().recover_volume_fence(volume_id, body)

    def reconcile_operation(self, body):
        self.require_write()
        return super().reconcile_operation(body)

    def create(self, body):
        self.require_write()
        return super().create(body)

    def action(self, ident, action, body):
        self.require_write()
        return super().action(ident, action, body)

    def guest_exec(self, ident, argv):
        self.require_write()
        return super().guest_exec(ident, argv)

    def terminal(self, ident, body):
        self.require_write()
        return super().terminal(ident, body)

    def snapshot(self):
        result = super().snapshot()
        result.update(project=self.user['project'], mode='sso-development')
        result.pop('state_path', None)
        return result

    def validate_terminal(self, original):
        if self.closed or time.time() >= self.expires:
            raise APIError(401, 'session_required', '企业登录已过期')
        user = (self.manager.verify(self.token, self.user['project']) if self.isolated_project
                else self.manager.verify(self.token))
        if user != self.user:
            raise APIError(403, 'identity_changed', '企业身份权限已变化，请重新登录')
        super().validate_terminal(original)

    def shutdown(self):
        if self.closed:
            return
        self.closed = True
        super().shutdown()
        self.config_path.unlink(missing_ok=True)
        self.config_path.parent.rmdir()


class SSOConsole:
    sso_mode = True

    def __init__(self, state, config_file):
        self.state = Path(state).resolve()
        if not Lab(self.state).data:
            raise RuntimeError('An enterprise laboratory manifest is required')
        info = Path(config_file).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 65536:
            raise ValueError('SSO configuration must be a private regular file (0600)')
        self.config = load(config_file)
        cfg = self.config
        required = ('public_origin', 'bridge_key', 'control_url', 'control_ca_file', 'issuer', 'client_id')
        if cfg.get('multi_tenant') is not True:
            required += ('project',)
        if any(not isinstance(cfg.get(key), str) or not cfg[key] for key in required):
            raise ValueError('Incomplete enterprise bridge configuration')
        if type(cfg.get('multi_tenant', False)) is not bool:
            raise ValueError('multi_tenant must be boolean')
        for key in ('public_origin', 'control_url'):
            value = urlsplit(cfg[key])
            if value.scheme != 'https' or not value.netloc or value.username or value.password or value.query or value.fragment or value.path:
                raise ValueError(key + ' must be an HTTPS origin without a trailing slash')
        self.public_site_url = None
        site = cfg.get('public_site_url', '')
        if not isinstance(site, str):
            raise ValueError('public_site_url must be a string')
        origin = urlsplit(cfg['public_origin'])
        if origin.hostname.startswith('app.'):
            site = site or 'https://hybridbox.singularity-x.ai/'
            if not re.fullmatch(r'https://[A-Za-z0-9.-]+(:[0-9]+)?/?', site) or urlsplit(site).hostname == origin.hostname:
                raise ValueError('public_site_url must be a separate HTTPS site root')
            self.public_site_url = site.rstrip('/') + '/'
        if len(cfg['bridge_key']) < 32:
            raise ValueError('Bridge key must contain at least 32 characters')
        ttl = cfg.get('session_ttl_seconds', 3600)
        if type(ttl) is not int or not 60 <= ttl <= 2592000:
            raise ValueError('Session lifetime must be 60–2592000 seconds')
        self.ttl = ttl
        context = ssl.create_default_context(cafile=cfg['control_ca_file'])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                        urllib.request.HTTPSHandler(context=context), NoRedirect())
        # A gateway ID represents exactly one verified bearer generation.
        # Keep CLI material short-lived, preferably in a private tmpfs directory.
        runtime = cfg.get('session_runtime_dir')
        if runtime is not None and (not isinstance(runtime, str) or not Path(runtime).is_absolute()
                                    or Path(runtime).resolve() != Path(runtime)):
            raise ValueError('Session runtime directory must be an absolute path without symlinks')
        self.sessions_path = Path(runtime) if runtime else self.state / 'console-sessions'
        self.sessions_path.mkdir(mode=0o700, exist_ok=True)
        info = self.sessions_path.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ValueError('Console session directory must be private')
        # Browser state lives in the gateway. Rebuild this cache on demand.
        for directory in self.sessions_path.iterdir():
            if re.fullmatch(r'[a-f0-9]{64}', directory.name) and directory.is_dir() and not directory.is_symlink():
                (directory / 'client.json').unlink(missing_ok=True)
                (directory / 'client.json.tmp').unlink(missing_ok=True)
                if not any(directory.iterdir()):
                    directory.rmdir()
        self.sessions = {}
        self.closed_ids = {}
        self.confirmed_rejected_intents = set()
        self.lock = threading.RLock()
        self.resource_lock = threading.RLock()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.sweep, daemon=True)
        self.thread.start()

    @property
    def multi_tenant(self):
        return self.config.get('multi_tenant') is True or self.config['project'] == '*'

    def project_state(self, project):
        if not self.multi_tenant:
            return self.state
        # Limits, operation intents and generated recipes must not share the
        # demo manifest. Hashing also separates IDs on case-insensitive hosts.
        directory = self.state / ('project-' + hashlib.sha256(project.encode()).hexdigest())
        directory.mkdir(mode=0o700, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_mode & 0o077:
            raise ValueError('Project directory must be private')
        manifest = directory / 'lab.json'
        if not manifest.exists():
            save(manifest, {'repository': str(ROOT), 'sandboxes': [], 'create_intents': []})
        return directory

    def bridge_identity(self, headers):
        key, ident = headers.get('X-Sbx-Bridge-Key', ''), headers.get('X-Sbx-Session', '')
        if not secrets.compare_digest(key, self.config['bridge_key']) or not SESSION.fullmatch(ident):
            raise APIError(401, 'gateway_required', '需要可信企业登录网关')
        return ident

    def verify(self, token, project=None):
        headers = {'Authorization': 'Bearer ' + token}
        if project is not None:
            if not PROJECT.fullmatch(project):
                raise APIError(403, 'identity_denied', '无效的项目标识')
            headers['X-HBX-Project'] = project
        req = urllib.request.Request(self.config['control_url'] + '/v1/identity', headers=headers)
        try:
            with self.opener.open(req, timeout=10) as response:
                payload = response.read((1 << 20) + 1)
                if len(payload) > 1 << 20:
                    raise ValueError('identity response too large')
                user = json.loads(payload)
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            if code not in (401, 403):
                raise APIError(503, 'identity_unavailable', '暂时无法验证企业身份，请稍后重试') from None
            status = 403 if code == 403 else 401
            raise APIError(status, 'session_required', '企业登录或项目权限已失效，请重新登录') from None
        except (OSError, ValueError):
            raise APIError(503, 'identity_unavailable', '暂时无法验证企业身份，请稍后重试') from None
        if (not isinstance(user, dict) or not isinstance(user.get('subject'), str) or not user['subject']
                or user.get('role') not in ('owner', 'operator', 'viewer')
                or not isinstance(user.get('project'), str)
                or (project is not None and user['project'] != project)
                or (not PROJECT.fullmatch(user['project']) if self.multi_tenant
                    else user['project'] != self.config['project'])):
            raise APIError(403, 'identity_denied', '当前身份未加入此项目')
        return {key: user[key] for key in ('subject', 'role', 'project')}

    def authenticate(self, headers):
        ident = self.bridge_identity(headers)
        authorization, csrf = headers.get('Authorization', ''), headers.get('X-Sbx-CSRF', '')
        if not authorization.startswith('Bearer ') or not SESSION.fullmatch(csrf):
            self.close(ident)
            raise APIError(401, 'session_required', '企业会话信息不完整')
        token = authorization[7:]
        if not token or len(token) > 16384:
            self.close(ident)
            raise APIError(401, 'session_required', '企业会话无效')
        with self.lock:
            prior = self.check_session(ident, token, csrf)
        project = headers.get('X-HBX-Project')
        try:
            user = self.verify(token, project) if project is not None else self.verify(token)
            # exp is read only after control has cryptographically verified this exact token.
            payload = token.split('.')[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
            expires = claims['exp']
            if type(expires) not in (int, float) or not time.time() < expires:
                raise ValueError('expired')
        except (IndexError, ValueError, KeyError, TypeError):
            self.close(ident)
            raise APIError(401, 'session_required', '企业登录已过期') from None
        except APIError as error:
            # A valid token can lose one project while retaining others.
            project_denied = (self.multi_tenant and error.status == 403
                              and error.code == 'session_required')
            if error.status in (401, 403) and not project_denied:
                self.close(ident)
            raise
        with self.lock:
            # Recheck after control I/O, including logout racing verification.
            c = self.check_session(ident, token, csrf)
            # Verification can finish after another request has already
            # installed a new project or role. Leave its credentials intact.
            if c is not prior and c is not None and c.user != user:
                raise APIError(409, 'workspace_changed', '工作空间已切换，请刷新重试')
            expires = min(expires, time.time() + self.ttl)
            if c:
                if c.user == user:
                    return c
                if (c.user['subject'] != user['subject'] or not self.multi_tenant
                        or project != user['project']):
                    self.close(ident)
                    raise APIError(401, 'session_changed', '企业会话已变化，请重新登录')
                # Retire only the previous project, without tombstoning the
                # browser or renewing its original session lifetime.
                expires = min(expires, c.expires)
                c.shutdown()
            elif len(self.sessions) >= MAX_BRIDGE_SESSIONS:
                raise APIError(503, 'session_limit', '登录会话已达到上限')
            c = UserConsole(self, ident, token, csrf, user, expires)
            self.sessions[ident] = c
            return c

    def check_session(self, ident, token, csrf):
        if ident in self.closed_ids:
            raise APIError(401, 'session_closed', '企业会话已结束，请重新登录')
        c = self.sessions.get(ident)
        if c and (c.closed or time.time() >= c.expires or not secrets.compare_digest(c.token, token)
                  or not secrets.compare_digest(c.csrf, csrf)):
            self.close(ident)
            raise APIError(401, 'session_changed', '企业会话已变化，请重新登录')
        return c

    def close(self, ident):
        with self.lock:
            c = self.sessions.pop(ident, None)
            self.closed_ids[ident] = time.time() + 28800
        if c:
            c.shutdown()

    def close_request(self, headers):
        self.close(self.bridge_identity(headers))

    def sweep(self):
        while not self.stopping.wait(2):
            with self.lock:
                expired = [ident for ident, c in self.sessions.items() if time.time() >= c.expires]
                self.closed_ids = {ident: until for ident, until in self.closed_ids.items() if time.time() < until}
            for ident in expired:
                self.close(ident)

    def shutdown(self):
        self.stopping.set()
        self.thread.join(timeout=3)
        with self.lock:
            ids = list(self.sessions)
        for ident in ids:
            self.close(ident)
