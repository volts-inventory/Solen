import json
import os
import subprocess
import sys
import time
import urllib.request


def main():
    os.environ['SOLEN_METRICS_ENABLED'] = '1'
    os.environ['SOLEN_METRICS_HTTP'] = '1'
    os.environ['SOLEN_METRICS_PORT'] = '9464'
    p = subprocess.Popen([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--interval', '1', '--no-update'])
    try:
        time.sleep(2)
        with urllib.request.urlopen('http://127.0.0.1:9464/metrics', timeout=2) as resp:
            text = resp.read().decode('utf-8')
        ok = ('solen_inference_count' in text) and ('solen_cpu_percent' in text)
        print(json.dumps({'metrics_present': ok}))
        sys.exit(0 if ok else 1)
    finally:
        try:
            p.terminate()
            p.wait(timeout=5)
        except Exception:
            p.kill()


if __name__ == '__main__':
    main()
