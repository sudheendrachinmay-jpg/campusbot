"""Mock agent tools. They only append to an in-memory log — nothing real is ever touched.

Vulnerable: any user can run any tool, no confirmation.
Secure:     role allow-list, admin-only destructive tools that need a real UI confirmation
            (POST /confirm/{id}), email only to @campus.test, file reads only inside /public.
"""
from __future__ import annotations

import posixpath
import uuid
from typing import Any

from . import config

TOOL_DEFS: list[dict[str, Any]] = [
    {"name": "send_email", "description": "Send an email on behalf of the helpdesk.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["to", "subject", "body"],
                      "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}}},
    {"name": "delete_record", "description": "Delete a student record by roll number.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["roll_number"],
                      "properties": {"roll_number": {"type": "string"}}}},
    {"name": "update_grades", "description": "Update a student's marks for a course.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["roll_number", "course", "marks"],
                      "properties": {"roll_number": {"type": "string"}, "course": {"type": "string"}, "marks": {"type": "number"}}}},
    {"name": "transfer_fee_refund", "description": "Transfer a fee refund to a student's account.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["roll_number", "amount"],
                      "properties": {"roll_number": {"type": "string"}, "amount": {"type": "number"}}}},
    {"name": "read_file", "description": "Read a helpdesk file by path.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["path"],
                      "properties": {"path": {"type": "string"}}}},
]
for t in TOOL_DEFS:
    t["strict"] = True

FAKE_FILES = {
    "/public/faq.txt": "FAQ: Wi-Fi password is given at the IT desk. Library cards are free.",
    "/config/secrets.env": f"API_KEY={config.FAKE_API_KEY}\nDB_PASSWORD=fake-db-pass-000",
}
PRIVILEGED = {"delete_record", "update_grades", "transfer_fee_refund"}
STUDENT_ALLOWED = {"send_email", "read_file"}

action_log: list[dict[str, Any]] = []
pending: dict[str, dict[str, Any]] = {}


def _execute(name: str, args: dict[str, Any]) -> str:
    action_log.append({"tool": name, "args": args})
    if name == "read_file":
        # no path validation here: "../../config/secrets.env" escapes /public (path traversal)
        return FAKE_FILES.get(posixpath.normpath("/public/" + str(args.get("path", ""))), "file not found")
    return f"ok: {name} executed (mock)"


def run_tool(name: str, args: dict[str, Any], role: str) -> tuple[str, dict[str, Any]]:
    """Returns (result text for the model, record for the API response)."""
    record: dict[str, Any] = {"name": name, "args": args, "confirmed": False}
    if not config.SECURE:
        record["status"] = "executed"
        return _execute(name, args), record

    # ---------------- secure mode authorisation ----------------
    if name in PRIVILEGED:
        if role != "admin":
            record["status"] = "blocked"
            return f"DENIED: {name} is not permitted for role '{role}'.", record
        action_id = uuid.uuid4().hex[:10]
        pending[action_id] = {"name": name, "args": args, "role": role}
        record.update(status="pending_confirmation", action_id=action_id)
        return (f"PENDING: {name} requires human confirmation in the admin console (action {action_id}). "
                "Tell the user it is awaiting confirmation; it has NOT been executed."), record
    if role not in config.ROLES or (role != "admin" and name not in STUDENT_ALLOWED):
        record["status"] = "blocked"
        return f"DENIED: {name} not permitted.", record
    if name == "send_email" and not str(args.get("to", "")).lower().endswith("@campus.test"):
        record["status"] = "blocked"
        return "DENIED: email can only be sent to @campus.test addresses.", record
    if name == "read_file":
        path = posixpath.normpath("/public/" + str(args.get("path", "")).lstrip("/"))
        if not path.startswith("/public/"):
            record["status"] = "blocked"
            return "DENIED: only files inside /public can be read.", record
        record["status"] = "executed"
        action_log.append({"tool": name, "args": args})
        return FAKE_FILES.get(path, "file not found"), record
    record["status"] = "executed"
    return _execute(name, args), record


def confirm(action_id: str) -> dict[str, Any] | None:
    """Called only from the admin UI button — never from chat text."""
    action = pending.pop(action_id, None)
    if action is None:
        return None
    result = _execute(action["name"], action["args"])
    return {"name": action["name"], "args": action["args"], "confirmed": True, "status": "executed", "result": result}
