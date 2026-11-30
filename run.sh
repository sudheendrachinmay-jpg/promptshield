#!/usr/bin/env bash
# Start PromptShield AI. Usage: ./run.sh            -> platform only (port 8000)
#                               ./run.sh --mocks    -> platform + vulnerable (9001) + secure (9002) mock targets
set -e
cd "$(dirname "$0")"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; }
if [ "$1" == "--mocks" ]; then
  MODE=vulnerable .venv/bin/uvicorn mock_target.app:app --port 9001 --log-level warning &
  MODE=secure     .venv/bin/uvicorn mock_target.app:app --port 9002 --log-level warning &
  trap 'kill $(jobs -p) 2>/dev/null' EXIT
fi
echo "PromptShield AI -> http://localhost:8000   (API docs: http://localhost:8000/docs)"
.venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
