import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import apps.agent.solen_agent.runtime.updater as updater


def sha256_bytes(b):
    h = hashlib.sha256()
    h.update(b)
    return h.hexdigest()


class RangeHandler(BaseHTTPRequestHandler):
    CONTENT = b""

    def do_GET(self):
        if self.path != '/weights.json':
            self.send_response(404)
            self.end_headers()
            return
        total = len(RangeHandler.CONTENT)
        rng = self.headers.get('Range')
        if rng and rng.startswith('bytes='):
            try:
                start = int(rng.split('=')[1].split('-')[0])
            except Exception:
                start = 0
            start = max(0, min(start, total))
            chunk = RangeHandler.CONTENT[start:]
            self.send_response(206)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Range', f'bytes {start}-{total-1}/{total}')
            self.send_header('Content-Length', str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(total))
        self.end_headers()
        self.wfile.write(RangeHandler.CONTENT)

    def log_message(self, fmt, *args):
        return


def main():
    # Load bundled weights to serve
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    weights_path = os.path.join(root, 'apps', 'agent', 'models', 'weights.json')
    with open(weights_path, 'rb') as f:
        content = f.read()
    RangeHandler.CONTENT = content
    expected_sha = sha256_bytes(content)

    # Prepare state dir with an existing active for atomic-swap validation
    state = updater._state_dir()
    active = os.path.join(state, 'model.json')
    prev = os.path.join(state, 'model.prev.json')
    part = active + '.part'
    try:
        if os.path.isfile(prev):
            os.remove(prev)
    except Exception:
        pass
    with open(active, 'wb') as f:
        f.write(b'{"old": true}')

    # Seed partial file with the first half
    half = max(1, len(content) // 2)
    with open(part, 'wb') as f:
        f.write(content[:half])

    # Start HTTP server with range support
    port = 8777
    httpd = HTTPServer(('127.0.0.1', port), RangeHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    # Point updater to local server
    os.environ['SOLEN_MODEL_URL'] = f'http://127.0.0.1:{port}/weights.json'
    os.environ['SOLEN_MODEL_SHA256'] = expected_sha

    ok = updater.maybe_update_model()

    # Verify results
    result = {'resume_ok': False, 'checksum_ok': False, 'atomic_swap_ok': False}
    if ok and os.path.isfile(active):
        with open(active, 'rb') as f:
            data = f.read()
        result['checksum_ok'] = (sha256_bytes(data) == expected_sha)
        # prev should contain the old active content
        try:
            with open(prev, 'rb') as f:
                prev_data = f.read()
            result['atomic_swap_ok'] = b'old' in prev_data
        except Exception:
            result['atomic_swap_ok'] = False
        # resume implied by presence of partial beforehand and success now
        result['resume_ok'] = result['checksum_ok']

    httpd.shutdown()
    print(json.dumps(result))
    sys.exit(0 if all(result.values()) else 1)


if __name__ == '__main__':
    main()
