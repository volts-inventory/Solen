import argparse
import http.server
import json
import os
import socketserver
import threading
import time

import requests


class FlakyHandler(http.server.BaseHTTPRequestHandler):
    reject_ratio = 0.5
    delay_ms = 50

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        _ = self.rfile.read(length)
        time.sleep(self.delay_ms / 1000.0)
        # Fail about half the time to trigger retries/backoff
        if time.time() * 1000 % 100 < FlakyHandler.reject_ratio * 100:
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b"retry later")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    def log_message(self, fmt, *args):
        return


def run_server(port, reject_ratio, delay_ms):
    FlakyHandler.reject_ratio = reject_ratio
    FlakyHandler.delay_ms = delay_ms
    with socketserver.TCPServer(("", port), FlakyHandler) as httpd:
        httpd.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=8787)
    ap.add_argument('--reject', type=float, default=0.5)
    ap.add_argument('--delay_ms', type=int, default=50)
    ap.add_argument('--seconds', type=int, default=10)
    args = ap.parse_args()

    t = threading.Thread(target=run_server, args=(args.port, args.reject, args.delay_ms), daemon=True)
    t.start()

    os.environ['SOLEN_TELEMETRY_ENABLED'] = '1'
    os.environ['SOLEN_TELEMETRY_EXPORTER'] = 'http'
    os.environ['SOLEN_TELEMETRY_ENDPOINT'] = f'http://127.0.0.1:{args.port}/ingest'
    os.environ['SOLEN_TELEMETRY_BATCH_SIZE'] = '10'
    os.environ['SOLEN_TELEMETRY_FLUSH_SECS'] = '1'

    start = time.time()
    sent = 0
    while time.time() - start < args.seconds:
        # Send synthetic telemetry directly
        try:
            requests.post(os.environ['SOLEN_TELEMETRY_ENDPOINT'], data=json.dumps([{'ts': int(time.time()), 'event': 'synthetic'}]), headers={'Content-Type': 'application/json'}, timeout=0.2)
        except Exception:
            pass
        time.sleep(0.01)
        sent += 1

    print(json.dumps({'sent_attempts': sent, 'reject_ratio': args.reject, 'delay_ms': args.delay_ms}))


if __name__ == '__main__':
    main()
