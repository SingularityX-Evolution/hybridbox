"""Serve the landing page through the real enterprise bridge, without a lab or login.

Uses the request handler, allowlist and response headers of scripts/console.py.
Prints the loopback address and runs until its standard input closes.
"""
from pathlib import Path
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts'))
import console


class PublicOnly:
    """Everything an enterprise bridge needs to answer requests without a session."""
    sso_mode = True
    config = {'public_origin': ''}

    def authenticate(self, headers):
        raise console.APIError(401, 'session_required', 'login required')

    def shutdown(self):
        pass


server = console.make_server(PublicOnly(), int(sys.argv[1]) if len(sys.argv) > 1 else 0)
server.daemon_threads = True
server.origin = f'http://{server.host}'
threading.Thread(target=server.serve_forever, daemon=True).start()
print(server.origin, flush=True)
sys.stdin.read()
server.shutdown()
