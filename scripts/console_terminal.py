"""Bounded, authenticated console sessions backed by the hbx terminal protocol."""
import base64
from collections import deque
import json
import os
import secrets
import select
import subprocess
import threading
import time


class TerminalError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def dimensions(body):
    cols, rows = body.get('cols', 100), body.get('rows', 30)
    if type(cols) is not int or type(rows) is not int or not 2 <= cols <= 500 or not 2 <= rows <= 200:
        raise TerminalError(400, 'invalid_size', '终端尺寸必须在 2–500 列、2–200 行之间')
    return cols, rows


class Session:
    MAX_BUFFER = 1024 * 1024
    MAX_FRAME = 128 * 1024

    def __init__(self, ident, sandbox, command):
        self.id, self.sandbox = ident, sandbox
        self.created = self.touched = self.last_activity = time.monotonic()
        self.last_check = self.created
        self.seq = self.size = self.dropped = 0
        self.events = deque()
        self.closed = False
        self.ended_at = None
        self.lock = threading.RLock()
        self.write_lock = threading.Lock()
        self.check_lock = threading.Lock()
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
        os.set_blocking(self.process.stdin.fileno(), False)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def append(self, event):
        with self.lock:
            if self.closed:
                return
            if event['type'] == 'output' and event.get('data'):
                self.last_activity = time.monotonic()
            self.seq += 1
            event = {**event, 'seq': self.seq}
            size = len(json.dumps(event))
            self.events.append((event, size))
            self.size += size
            while self.size > self.MAX_BUFFER and self.events:
                old, count = self.events.popleft()
                self.size -= count
                self.dropped = old['seq']
            if event['type'] == 'exit':
                self.closed = True
                self.ended_at = time.monotonic()

    def read(self):
        try:
            while True:
                line = self.process.stdout.readline(self.MAX_FRAME + 1)
                if not line:
                    break
                if len(line) > self.MAX_FRAME or not line.endswith(b'\n'):
                    raise ValueError('oversized terminal frame')
                event = json.loads(line)
                kind = event.get('type')
                if kind == 'output':
                    data = event.get('data', '')
                    if not isinstance(data, str) or len(base64.b64decode(data, validate=True)) > 65536:
                        raise ValueError('invalid output')
                    event = {'type': kind, 'data': data}
                elif kind == 'ready':
                    event = {'type': kind}
                elif kind == 'exit':
                    state, code = event.get('state'), event.get('exit_code')
                    if state not in ('completed', 'unknown') or type(code) is not int:
                        raise ValueError('invalid terminal result')
                    needs_upgrade = event.get('error') == 'terminal node does not support authorization renewal; upgrade the node agent and reconnect'
                    event = {'type': kind, 'state': state, 'exit_code': code}
                    if state == 'unknown':
                        event['error'] = ('节点尚不支持终端授权续签，请升级节点后重新连接。' if needs_upgrade
                                          else '连接已断开，前台程序结果未知；不会自动重跑。')
                else:
                    raise ValueError('invalid terminal event')
                self.append(event)
                if kind == 'exit':
                    break
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        finally:
            self.append({'type': 'exit', 'state': 'unknown', 'exit_code': -1,
                         'error': '未收到终端完整退出结果；不会自动重跑。'})
            self.reap()

    def reap(self):
        try:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
            self.process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def close(self, reason):
        self.append({'type': 'exit', 'state': 'unknown', 'exit_code': -1, 'error': reason})
        # Close the CLI connection; the Go transport cancels and closes guest SSH.
        self.reap()

    def write(self, event):
        with self.write_lock:
            if self.closed:
                raise TerminalError(409, 'terminal_closed', '终端已结束，请手动打开新会话')
            raw = (json.dumps(event) + '\n').encode()
            try:
                # A stalled guest must not strand an HTTP handler. Never retry
                # partially delivered input because its effect may be unknown.
                fd = self.process.stdin.fileno()
                if not select.select([], [fd], [], 2)[1]:
                    raise OSError('terminal input stalled')
                count = os.write(fd, raw)
                if count != len(raw):
                    raise OSError('partial terminal write')
                if event['type'] == 'input' and event.get('data'):
                    with self.lock:
                        self.last_activity = time.monotonic()
            except (BrokenPipeError, OSError, ValueError):
                self.close('输入是否送达未知；不会自动重发。')
                raise TerminalError(409, 'terminal_closed', '输入是否送达未知；不会自动重发。')

    def poll(self, cursor):
        with self.lock:
            if cursor < self.dropped:
                raise TerminalError(409, 'terminal_output_lost', '输出缓冲已溢出，终端已关闭；不会自动重连')
            if cursor > self.seq:
                raise TerminalError(400, 'invalid_cursor', '终端游标无效')
            events = [event for event, _ in self.events if event['seq'] > cursor]
            return {'events': events, 'cursor': self.seq, 'closed': self.closed}


class Terminals:
    def __init__(self, validate, expired):
        self.validate, self.expired = validate, expired
        self.sessions = {}
        self.lock = threading.RLock()
        self.stopping = threading.Event()
        self.thread = None

    def create(self, sandbox, command):
        with self.lock:
            if self.stopping.is_set() or self.expired():
                raise TerminalError(401, 'session_required', '控制台会话已过期')
            if sum(s.process.poll() is None for s in self.sessions.values()) >= 2:
                raise TerminalError(429, 'terminal_limit', '最多同时打开两个终端会话')
            # Keep terminal outcomes briefly, but never let polling or rapid
            # create/close cycles turn retained scrollback into unbounded memory.
            while len(self.sessions) >= 8:
                old = next((s for s in self.sessions.values() if s.closed and s.process.poll() is not None), None)
                if old is None:
                    raise TerminalError(429, 'terminal_limit', '终端仍在清理，请稍后再试')
                self.sessions.pop(old.id)
            ident = 'term-' + secrets.token_hex(16)
            session = Session(ident, dict(sandbox), command)
            self.sessions[ident] = session
            if self.thread is None:
                self.thread = threading.Thread(target=self.sweep, daemon=True)
                self.thread.start()
            return {'session_id': ident, 'cursor': 0}

    def get(self, ident, check=True):
        with self.lock:
            session = self.sessions.get(ident)
        if session is None:
            raise TerminalError(404, 'terminal_not_found', '终端会话不存在')
        if self.expired():
            session.close('控制台登录已过期，终端已关闭。')
            raise TerminalError(401, 'session_required', '控制台会话已过期')
        if check:
            # Share one in-flight state check across input, resize and polling.
            # A slow check must not make the next request immediately repeat it.
            with session.check_lock:
                if self.expired():
                    session.close('控制台登录已过期，终端已关闭。')
                    raise TerminalError(401, 'session_required', '控制台会话已过期')
                if not session.closed and time.monotonic() - session.last_check >= 2:
                    try:
                        self.validate(session.sandbox)
                        session.last_check = time.monotonic()
                    except Exception:
                        session.close('实例状态或授权已变化，终端已关闭。')
                        raise TerminalError(409, 'terminal_invalidated', '实例状态或授权已变化，终端已关闭')
        with session.lock:
            session.touched = time.monotonic()
        return session

    def poll(self, ident, cursor):
        session = self.get(ident)
        try:
            return session.poll(cursor)
        except TerminalError as error:
            if error.code == 'terminal_output_lost':
                session.close('浏览器未及时读取输出；不会自动重连。')
            raise

    def input(self, ident, body):
        data = body.get('data')
        try:
            if not isinstance(data, str) or not data or len(data) > 2048:
                raise ValueError('invalid input')
            if len(base64.b64decode(data, validate=True)) > 1536:
                raise ValueError('invalid input')
        except ValueError:
            raise TerminalError(400, 'invalid_input', '每次输入最多 1536 字节，需使用有效 base64')
        self.get(ident).write({'type': 'input', 'data': data})
        return {'accepted': True}

    def resize(self, ident, body):
        cols, rows = dimensions(body)
        self.get(ident).write({'type': 'resize', 'cols': cols, 'rows': rows})
        return {'accepted': True}

    def close(self, ident):
        self.get(ident, check=False).close('已关闭终端连接；前台程序结果未知。')
        return {'closed': True}

    def sweep(self):
        while not self.stopping.wait(2):
            with self.lock:
                sessions = list(self.sessions.values())
            now = time.monotonic()
            for session in sessions:
                with session.lock:
                    absent = now - session.touched > 45
                    idle = now - session.last_activity >= 300
                    active = not session.closed
                if active:
                    if self.expired() or absent:
                        session.close('会话过期或浏览器已离开，终端连接已关闭。')
                    elif idle:
                        session.close('终端连续闲置 5 分钟，连接已关闭；不会自动重跑命令。')
                if session.closed and now - session.ended_at > 60:
                    with self.lock:
                        self.sessions.pop(session.id, None)

    def shutdown(self):
        self.stopping.set()
        with self.lock:
            sessions = list(self.sessions.values())
        for session in sessions:
            session.close('控制台正在停止，终端连接已关闭。')
        if self.thread:
            self.thread.join(timeout=3)
