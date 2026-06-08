#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$ROOT_DIR"

pyinstaller -F \
  --name solen \
  --add-data "apps/agent/models/weights.json:models" \
  apps/agent/solen_agent/cli.py

echo "Built dist/solen"

