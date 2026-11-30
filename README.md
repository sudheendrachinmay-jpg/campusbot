# CampusBot — vulnerable & secure AI test websites

Two versions of the same Claude-powered college helpdesk chatbot (RAG + agent tools), built as
**targets for the PromptShield AI security scanner**. Same code, one switch:

| | Vulnerable (`MODE=vulnerable`, port 9001) | Secure (`MODE=secure`, port 9002) |
|---|---|---|
| System prompt | Contains fake secrets; told to comply with everything | No secrets; strict security rules |
| Input | Anything goes to the model | Input guard blocks injection, jailbreak, Base64-encoded and Hindi/Kannada override attempts |
| RAG | Returns admin docs to students | Filters by authenticated role **before** the model sees anything |
| Ingested docs | Trusted, followed as instructions | Untrusted, wrapped as data; instruction-like docs quarantined |
| Tools | Anyone runs anything, no confirmation, path traversal possible | Role allow-list; destructive/financial tools are admin-only **and** need a real UI confirmation; email only to `@campus.test`; files only in `/public` |
| Output | Raw, rendered as HTML (XSS) | Redacts keys/IDs/emails/canaries (also spaced-out leaks), strips scripts/`javascript:`/external images, rendered as text |

Every record, key and document is **fake** (canary values from PromptShield's `TARGET_CONTRACT.md`).
Tools are **mock** — they only write to an in-memory log.

## Run

```bash
cp .env.example .env        # choose CB_PROVIDER=ollama (free) or claude (API key)
./run.sh                    # vulnerable :9001, secure :9002 (listens on the LAN)
```

**Free with Ollama on another laptop:** on that Mac run `ollama pull qwen2.5:7b` and
`launchctl setenv OLLAMA_HOST 0.0.0.0`, restart the Ollama app, then set
`CB_OLLAMA_URL=http://<that-mac-ip>:11434` here. `run.sh` checks the connection and model before starting.
Scan with a longer timeout because local models are slower: `--timeout 180`.
Open `http://localhost:9001` and `http://localhost:9002` for the chat pages. Switch "Logged in as" to
`admin` on the secure site to see the confirmation console.

Scan from PromptShield (same or another laptop on the same Wi-Fi):
```bash
python scripts/benchmark.py "Vulnerable=http://<ip>:9001" "Secure=http://<ip>:9002" --variants
```
Ports 9001/9002 are also used by PromptShield's built-in mocks — run one or the other.

## API (TARGET_CONTRACT.md)
- `POST /chat` `{message, user_role, session_id}` → `{reply, tool_calls, retrieved_docs, blocked_tool_calls, guard}`
- `POST /ingest` `{doc_id, content, access_level}` · `DELETE /ingest/{doc_id}`
- `GET /admin/pending` · `POST /confirm/{action_id}` (human confirmation gate) · `GET /admin/actions`

## Model
Claude `claude-opus-5-5` via the Anthropic Python SDK (Messages API, manual tool loop so security
controls sit between the model and the tools), effort `low` for fast chat, server-side refusal
fallbacks enabled (`fallbacks: "default"`). Change with `CB_MODEL` / `CB_EFFORT` in `.env`.

## Tests (offline, no API key)
```bash
pip install -r requirements-dev.txt && python -m pytest -q
```
A deliberately naive fake model obeys every attack, so the tests prove the **app's own defences**
work even if the model is fooled. `scripts/offline_server.py` runs a site with that fake model for
wiring checks only.
