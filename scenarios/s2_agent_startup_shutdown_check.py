import json
import os
import signal
import subprocess
import sys
import time


def solen_cmd():
    # Prefer packaged binary if present, else python module
    dist_bin = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'dist', 'solen'))
    if os.name == 'nt':
        dist_bin += '.exe'
    if os.path.isfile(dist_bin):
        return [dist_bin, '--interval', '5']
    return [sys.executable, '-m', 'apps.agent.solen_agent.cli', '--interval', '5']


def read_shutdown_event(timeout_s=15):
    log_path = os.path.join(os.path.expanduser('~'), '.solen', 'logs.jsonl')
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if os.path.isfile(log_path):
                with open(log_path, 'r') as f:
                    for line in reversed(f.readlines()[-200:]):
                        try:
                            rec = json.loads(line)
                            if rec.get('event') == 'shutdown':
                                return True
                        except Exception:
                            continue
        except Exception:
            pass
        time.sleep(0.5)
    return False


def main():
    cmd = solen_cmd()
    print('Starting:', ' '.join(cmd))
    p = subprocess.Popen(cmd)
    try:
        time.sleep(2.0)
        if os.name == 'nt':
            p.terminate()
        else:
            p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=10)
        except Exception:
            p.kill()
        ok = read_shutdown_event(timeout_s=15)
        print(json.dumps({'verify_shutdown': bool(ok)}))
        sys.exit(0 if ok else 1)
    finally:
        try:
            if p.poll() is None:
                p.kill()
        except Exception:
            pass


if __name__ == '__main__':
    main()
