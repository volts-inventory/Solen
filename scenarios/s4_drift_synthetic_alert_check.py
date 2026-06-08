import json
import os
import subprocess
import sys
import time


def main():
    os.environ['SOLEN_DRIFT_ENABLED'] = '1'
    os.environ['SOLEN_DRIFT_WINDOW'] = '20'
    os.environ['SOLEN_DRIFT_Z'] = '3.0'
    # Run with short interval to emit more observations
    p = subprocess.Popen([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--interval', '1', '--no-update'])
    try:
        # Wait a bit then spike a feature by generating many processes quickly
        time.sleep(3)
        # We cannot spawn many processes portably here; rely on natural variance and longer wait
        time.sleep(5)
        # Scan logs for drift_alert
        path = os.path.join(os.path.expanduser('~'), '.solen', 'logs.jsonl')
        ok = False
        if os.path.isfile(path):
            try:
                with open(path, 'r') as f:
                    lines = f.readlines()[-1000:]
                for line in reversed(lines):
                    try:
                        rec = json.loads(line)
                        if rec.get('event') == 'drift_alert':
                            ok = True
                            break
                    except Exception:
                        continue
            except Exception:
                ok = False
        print(json.dumps({'drift_alert_seen': ok}))
        sys.exit(0 if ok else 1)
    finally:
        try:
            p.terminate()
            p.wait(timeout=5)
        except Exception:
            p.kill()


if __name__ == '__main__':
    main()
