Solen Packaging Guide

### Overview
This document explains how to create single-file binaries with PyInstaller and how to run Solen as a service on macOS, Linux, and Windows.

### Prerequisites
- Python 3.9+
- `pip install pyinstaller`

### Include Model Weights
The runtime can load a bundled `models/weights.json` when no updated model exists in `~/.solen/state/model.json`. The build must include the weights file as app data. Build scripts below handle this automatically.

### Build Commands

macOS/Linux (bash):
```bash
./packaging/build_mac.sh   # on macOS
./packaging/build_linux.sh # on Linux
```

Windows (Command Prompt):
```bat
packaging\build_windows.bat
```

Artifacts are written to `dist/` as `solen` (or `solen.exe` on Windows).

Notes:
- The build uses `--add-data apps/agent/models/weights.json:models` (or `;models` on Windows) so the binary contains the bundled weights. The runtime resolves this via an internal resource-path helper.
- You can still override with `SOLEN_MODEL_URL` and `SOLEN_MODEL_SHA256` at runtime; downloaded models are stored under `~/.solen/state/model.json`.

### Health Check and Verification
Run a quick health probe from source or the packaged binary:
```bash
./dist/solen --health
```

End-to-end start/stop verification:
```bash
python -m scenarios.s2_agent_startup_shutdown_check
```
The scenario launches the agent with a short interval, sends a termination signal, and checks for a structured `shutdown` event in `~/.solen/logs.jsonl`.

### Service Templates
Templates are provided under `packaging/services/`:
- macOS `launchd`: `solen.launchd.plist`
- Linux `systemd`: `solen.service`
- Windows Task Scheduler: `solen_task.xml`

Fill in absolute paths for your environment and adjust the interval as needed.

### Troubleshooting
- If the packaged binary cannot find weights, ensure the `--add-data` flag was included or use `SOLEN_MODEL_URL`.
- Ensure `~/.solen/` is writable so logs and state can be persisted.

