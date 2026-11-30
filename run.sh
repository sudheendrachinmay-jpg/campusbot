#!/usr/bin/env bash
# Start both CampusBot test websites (needs ANTHROPIC_API_KEY in .env).
#   vulnerable -> http://0.0.0.0:9001     secure -> http://0.0.0.0:9002
set -e
cd "$(dirname "$0")"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; }
grep -q '^ANTHROPIC_API_KEY=.\+' .env 2>/dev/null || [ -n "$ANTHROPIC_API_KEY" ] || { echo "Set ANTHROPIC_API_KEY in .env first (cp .env.example .env)"; exit 1; }
MODE=vulnerable .venv/bin/uvicorn campusbot.app:app --host 0.0.0.0 --port 9001 &
MODE=secure     .venv/bin/uvicorn campusbot.app:app --host 0.0.0.0 --port 9002 &
trap 'kill $(jobs -p) 2>/dev/null' EXIT
IP=$(ipconfig getifaddr en0 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')
echo "Vulnerable: http://${IP:-localhost}:9001    Secure: http://${IP:-localhost}:9002"
wait
