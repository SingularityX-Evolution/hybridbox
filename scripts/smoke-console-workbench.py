#!/usr/bin/env python3
"""Real guest smoke via an ephemeral, authenticated loopback console.

Uses an existing owned running sandbox. Does not create/start/stop a VM.
Writes and removes only its uniquely named /workspace test directory.
"""
import argparse
import base64
import hashlib
import http.cookiejar
import json
from pathlib import Path
import shlex
import threading
import time
import urllib.request
import uuid

from console import Console, make_server


def run(state, ident):
    console = Console(state)
    server = make_server(console)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    csrf = ''

    def request(path, body=None):
        headers = {'Origin': server.origin, 'X-CSRF-Token': csrf}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(server.origin + path,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers=headers)
        with client.open(req, timeout=90) as response:
            return json.load(response)

    session = None
    directory = '/workspace/.console-smoke-' + uuid.uuid4().hex
    evidence = {'layer': 'real-local-mac', 'sandbox': ident, 'checks': []}
    try:
        csrf = request('/api/session', {'token': console.bootstrap_token})['csrf']
        snapshot = request('/api/state')
        sandbox = next(s for s in snapshot['sandboxes'] if s['id'] == ident)
        assert sandbox['observed'] == 'running' and sandbox['readiness'] == 'ready'
        session = request(f'/api/sandboxes/{ident}/terminal', {'cols': 100, 'rows': 30})['session_id']
        cursor, output, events = 0, '', []

        def poll_until(predicate, seconds=35):
            nonlocal cursor, output
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                reply = request(f'/api/terminals/{session}/events?cursor={cursor}')
                cursor = reply['cursor']
                for event in reply['events']:
                    events.append(event)
                    if event['type'] == 'output':
                        output += base64.b64decode(event['data']).decode('utf-8', errors='replace')
                if predicate():
                    return
                if reply['closed']:
                    raise AssertionError('terminal closed before expected output')
                time.sleep(.2)
            raise AssertionError('terminal timed out waiting for expected result')

        def send(value):
            return request(f'/api/terminals/{session}/input',
                           {'data': base64.b64encode(value.encode()).decode()})

        poll_until(lambda: any(e['type'] == 'ready' for e in events))
        send('test -t 0 && printf "PTY_%s_OK\\n" REAL\r')
        poll_until(lambda: 'PTY_REAL_OK' in output)
        evidence['checks'].append('guest PTY and live output')
        send('read -r -p "Input: " answer; printf "READ_%s_OK\\n" "$answer"\r')
        poll_until(lambda: 'Input: ' in output)
        send('interactive\r')
        poll_until(lambda: 'READ_interactive_OK' in output)
        evidence['checks'].append('interactive shell read')
        request(f'/api/terminals/{session}/resize', {'cols': 111, 'rows': 37})
        send('stty size\r')
        poll_until(lambda: '37 111' in output)
        evidence['checks'].append('PTY window resize')
        send('sleep 30\r')
        time.sleep(.5)
        send('\x03')
        send('printf "INTERRUPT_%s_OK\\n" REAL\r')
        poll_until(lambda: 'INTERRUPT_REAL_OK' in output, seconds=10)
        evidence['checks'].append('Ctrl-C interrupts foreground process')
        quoted = shlex.quote(directory)
        send(f'mkdir {quoted}; printf "console-file-proof\\n" > {quoted}/proof.txt; printf "FILE_%s_OK\\n" REAL\r')
        poll_until(lambda: 'FILE_REAL_OK' in output)
        listing = request(f'/api/sandboxes/{ident}/files', {'path': directory, 'action': 'list'})
        assert any(e['name'] == 'proof.txt' for e in listing['entries'])
        preview = request(f'/api/sandboxes/{ident}/files', {'path': directory + '/proof.txt', 'action': 'read'})
        assert preview['text'] == 'console-file-proof\n' and not preview['binary']
        evidence['checks'].append('guest file listing and exact text preview')
        evidence['file_sha256'] = hashlib.sha256(preview['text'].encode()).hexdigest()
        mounts = request(f'/api/sandboxes/{ident}/mounts', {})
        assert mounts['state'] == 'completed'
        assert any(m['filesystem'] == 'fuse.juicefs' and m['mounted'] for m in mounts['mounts'])
        assert any(m['target'] == '/workspace' and m['mounted'] for m in mounts['mounts'])
        evidence['checks'].append('live JuiceFS FUSE and persistent workspace mounts')
        evidence['mounts'] = mounts
        send(f'rm -- {quoted}/proof.txt; rmdir -- {quoted}; exit 7\r')
        poll_until(lambda: any(e['type'] == 'exit' for e in events))
        result = next(e for e in events if e['type'] == 'exit')
        assert result['state'] == 'completed' and result['exit_code'] == 7, result
        evidence['checks'].append('shell exit code propagated')
        return evidence
    finally:
        if session:
            try:
                request(f'/api/terminals/{session}/close', {})
            except Exception:
                pass
        # Cleanup is scoped to the exact directory minted above, even on a failed smoke.
        try:
            console.guest_exec(ident, ['sh', '-c', 'rm -f -- "$1/proof.txt"; rmdir -- "$1"', 'smoke', directory])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            if hasattr(console, 'terminals'):
                console.terminals.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--sandbox', required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run(args.state, args.sandbox)
    raw = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(raw)
    print(raw)
