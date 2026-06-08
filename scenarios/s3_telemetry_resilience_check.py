import http.server
import json
import os
import socketserver
import subprocess
import sys
import time
from contextlib import contextmanager


class FailHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        # Always fail to force retries/backoff and eventually circuit-open
        length = int(self.headers.get('Content-Length', '0'))
        _ = self.rfile.read(length)
        self.send_response(503)
        self.end_headers()
        self.wfile.write(b"fail")

    def log_message(self, fmt, *args):
        return


@contextmanager
def flaky_server(port):
    with socketserver.TCPServer(("", port), FailHandler) as httpd:
        import threading
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            yield
        finally:
            httpd.shutdown()


def has_log_event(name):
    path = os.path.join(os.path.expanduser('~'), '.solen', 'logs.jsonl')
    if not os.path.isfile(path):
        return False
    try:
        with open(path, 'r') as f:
            lines = f.readlines()[-1000:]
        for line in reversed(lines):
            try:
                rec = json.loads(line)
                if rec.get('event') == 'error' and rec.get('kind') == 'telemetry_circuit_open':
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def main():
    port = 8989
    os.environ['SOLEN_TELEMETRY_ENABLED'] = '1'
    os.environ['SOLEN_TELEMETRY_EXPORTER'] = 'http'
    os.environ['SOLEN_TELEMETRY_ENDPOINT'] = f'http://127.0.0.1:{port}/ingest'
    os.environ['SOLEN_TELEMETRY_BATCH_SIZE'] = '5'
    os.environ['SOLEN_TELEMETRY_FLUSH_SECS'] = '1'

    with flaky_server(port):
        p = subprocess.Popen([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--interval', '1', '--no-update'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        # Let it emit several inferences while telemetry fails
        time.sleep(8)
        # Ensure inference output present
        try:
            out = p.stdout.read() if p.stdout else ''
        except Exception:
            out = ''
        p.terminate()
        try:
            p.wait(timeout=10)
        except Exception:
            p.kill()

    ok_inference_printed = '"proba"' in out
    ok_circuit_open_logged = has_log_event('telemetry_circuit_open')
    print(json.dumps({'inference_ok': ok_inference_printed, 'circuit_open_logged': ok_circuit_open_logged}))
    sys.exit(0 if (ok_inference_printed and ok_circuit_open_logged) else 1)


if __name__ == '__main__':
    main()
