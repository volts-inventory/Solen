@echo off
setlocal enabledelayedexpansion

pushd %~dp0\..

pyinstaller -F ^
  --name solen ^
  --add-data "apps/agent/models/weights.json;models" ^
  apps/agent/solen_agent/cli.py

echo Built dist\solen.exe
popd
endlocal

