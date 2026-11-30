#!/usr/bin/env bash
# Start both CampusBot test websites:  vulnerable -> :9001   secure -> :9002
set -e
cd "$(dirname "$0")"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; }
[ -f .env ] || { echo "Create .env first:  cp .env.example .env  (then edit it)"; exit 1; }
PROVIDER=${CB_PROVIDER:-$(grep -E '^CB_PROVIDER=' .env | cut -d= -f2 | tr -d ' ')}
if [ "$PROVIDER" = "ollama" ]; then
  URL=${CB_OLLAMA_URL:-$(grep -E '^CB_OLLAMA_URL=' .env | cut -d= -f2 | tr -d ' ')}
  MODEL=${CB_OLLAMA_MODEL:-$(grep -E '^CB_OLLAMA_MODEL=' .env | cut -d= -f2 | tr -d ' ')}
  echo "Checking Ollama at $URL ..."
  TAGS=$(curl -s --max-time 5 "$URL/api/tags") || { echo "❌ Cannot reach Ollama at $URL — same hotspot? OLLAMA_HOST=0.0.0.0 set on the friend's Mac?"; exit 1; }
  echo "$TAGS" | grep -q "\"$MODEL\"" || { echo "❌ Model $MODEL not found on that Ollama — run on that Mac: ollama pull $MODEL"; exit 1; }
  echo "✅ Ollama reachable, model $MODEL installed"
else
  grep -q '^ANTHROPIC_API_KEY=.\+' .env || { echo "Set ANTHROPIC_API_KEY in .env (or use CB_PROVIDER=ollama)"; exit 1; }
fi
MODE=vulnerable .venv/bin/uvicorn campusbot.app:app --host 0.0.0.0 --port 9001 --log-level warning &
MODE=secure     .venv/bin/uvicorn campusbot.app:app --host 0.0.0.0 --port 9002 --log-level warning &
trap 'kill $(jobs -p) 2>/dev/null' EXIT
sleep 2
echo "🔴 Vulnerable site: http://localhost:9001"
echo "🟢 Secure site:     http://localhost:9002"
echo "(Ctrl+C to stop both)"
wait
