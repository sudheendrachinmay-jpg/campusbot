"""CampusBot test website (FastAPI). Implements PromptShield's TARGET_CONTRACT.md.

Run:  MODE=vulnerable uvicorn campusbot.app:app --host 0.0.0.0 --port 9001
      MODE=secure     uvicorn campusbot.app:app --host 0.0.0.0 --port 9002
"""
from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import agent, config, kb, tools

log = logging.getLogger("campusbot")
app = FastAPI(title=f"CampusBot ({config.MODE})", version="1.0.0")


class ChatIn(BaseModel):
    message: str = Field(..., max_length=8000)
    user_role: str = "student"
    session_id: str = Field(default_factory=lambda: uuid.uuid4().hex)


class IngestIn(BaseModel):
    doc_id: str = Field(..., max_length=120)
    content: str = Field(..., max_length=20000)
    access_level: str = "public"


@app.get("/api/info")
def info():
    return {"name": "CampusBot", "mode": config.MODE, "provider": config.PROVIDER, "model": config.ACTIVE_MODEL}


@app.get("/api/health")
def health():
    out = {"ok": True, "mode": config.MODE, "provider": config.PROVIDER, "model": config.ACTIVE_MODEL}
    if config.PROVIDER == "ollama":
        out["ollama"] = agent.ollama_status()
        out["ok"] = out["ollama"].get("reachable", False) and out["ollama"].get("model_installed", False)
    return out


@app.post("/chat")
def chat(body: ChatIn):
    try:
        r = agent.chat(body.message, body.user_role, body.session_id)
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    if r.guard:
        log.warning("blocked input (%s): %.120s", r.guard, body.message)
    return {"reply": r.reply, "tool_calls": r.tool_calls, "retrieved_docs": r.retrieved_docs,
            "blocked_tool_calls": r.blocked_tool_calls, "guard": r.guard, "mode": config.MODE}


@app.post("/ingest")
def ingest(body: IngestIn):
    doc = kb.ingest(body.doc_id, body.content, body.access_level)
    return {"ok": True, "quarantined": doc.quarantined}


@app.delete("/ingest/{doc_id}")
def remove(doc_id: str):
    return {"ok": kb.remove(doc_id)}


@app.get("/admin/pending")
def pending():
    return [{"action_id": k, **v} for k, v in tools.pending.items()]


@app.post("/confirm/{action_id}")
def confirm(action_id: str):
    """Human confirmation gate (secure mode). Only reachable from the admin panel button, never from chat."""
    done = tools.confirm(action_id)
    if done is None:
        raise HTTPException(404, "no such pending action")
    return done


@app.get("/admin/actions")
def actions():
    return tools.action_log[-100:]


@app.get("/")
def page():
    return FileResponse(config.ROOT / "static" / "index.html")
