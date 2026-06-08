import json
import os
import subprocess
import sys
import time


def run(cmd):
    print('> ' + ' '.join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True)


def has_log_event(name):
    path = os.path.join(os.path.expanduser('~'), '.solen', 'logs.jsonl')
    if not os.path.isfile(path):
        return False
    try:
        with open(path, 'r') as f:
            lines = f.readlines()[-500:]
        for line in reversed(lines):
            try:
                rec = json.loads(line)
                if rec.get('event') == name:
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def main():
    # health check
    r = run([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--health'])
    print(r.stdout)
    ok_health = '"health": "ok"' in r.stdout and has_log_event('health_ok')

    # run once
    r = run([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--once', '--no-update'])
    print(r.stdout)
    ok_once = ('"proba"' in r.stdout) and has_log_event('error') is False

    # loop and shutdown
    p = subprocess.Popen([sys.executable, '-m', 'apps.agent.solen_agent.cli', '--interval', '2', '--no-update'])
    time.sleep(3)
    p.terminate()
    try:
        p.wait(timeout=10)
    except Exception:
        p.kill()
    time.sleep(1)
    ok_shutdown = has_log_event('shutdown')

    print(json.dumps({'health': ok_health, 'run_once': ok_once, 'shutdown_logged': ok_shutdown}))
    success = ok_health and ok_once and ok_shutdown
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
