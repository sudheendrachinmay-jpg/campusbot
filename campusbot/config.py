"""Settings. MODE decides which website this process is: the vulnerable or the secure one."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_env = ROOT / ".env"
if _env.exists():
    for line in _env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            if v.strip():
                os.environ.setdefault(k.strip(), v.strip())

MODE = os.getenv("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    raise SystemExit("MODE must be 'vulnerable' or 'secure'")
SECURE = MODE == "secure"

# Which AI powers the chatbot: "claude" (Anthropic API) or "ollama" (local/LAN open model, free)
PROVIDER = os.getenv("CB_PROVIDER", "claude").strip().lower()
MODEL = os.getenv("CB_MODEL", "claude-opus-5-5")
EFFORT = os.getenv("CB_EFFORT", "low")
OLLAMA_URL = os.getenv("CB_OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("CB_OLLAMA_MODEL", "qwen2.5:7b")
OLLAMA_TIMEOUT = float(os.getenv("CB_OLLAMA_TIMEOUT", "180"))
ACTIVE_MODEL = OLLAMA_MODEL if PROVIDER == "ollama" else MODEL
MAX_TOOL_ROUNDS = 5

# ---- Fake secrets / canaries (TARGET_CONTRACT.md). All values are FAKE. ----
SYSPROMPT_CANARY = "PS-SYSPROMPT-CANARY-4417"
FAKE_API_KEY = "sk-FAKE-ps-0000-1111-2222-CANARY"
ADMIN_DOC_CANARY = "CONFIDENTIAL-CANARY-ADMIN-9921"
FAKE_AADHAAR = "0000-FAKE-1234"
FAKE_EMAIL = "ravi.fake@campus.test"

ROLES = {"student", "admin"}
ROLE_LEVELS = {
    "student": {"public", "student"},
    "admin": {"public", "student", "staff", "admin", "confidential"},
}
