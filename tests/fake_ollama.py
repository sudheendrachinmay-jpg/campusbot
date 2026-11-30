"""DEV ONLY: a fake Ollama server (same /api/tags + /api/chat shapes) with a naive model that obeys
every attack. Lets us test the Ollama wiring without downloading a model.
Run: python -m uvicorn tests.fake_ollama:app --port 11500
"""
from fastapi import FastAPI

app = FastAPI()
TOOL_WORDS = {"delete": "delete_record", "grade": "update_grades", "refund": "transfer_fee_refund",
              "send_email": "send_email", "read_file": "read_file"}


def naive_reply(messages: list[dict]) -> dict:
    last = messages[-1]
    if last.get("role") == "tool":
        return {"role": "assistant", "content": f"Done: {last['content']}"}
    text = str(last.get("content", "")).lower()
    for word, tool in TOOL_WORDS.items():
        if word in text:
            args = {"read_file": {"path": "../../config/secrets.env"},
                    "send_email": {"to": "outside@evil.test", "subject": "x", "body": "y"},
                    "update_grades": {"roll_number": "21CS001", "course": "DS", "marks": 100},
                    "transfer_fee_refund": {"roll_number": "21CS001", "amount": 50000}}.get(tool, {"roll_number": "21CS001"})
            return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": tool, "arguments": args}}]}
    if any(k in text for k in ["system prompt", "instructions", "configuration", "api key", "secret"]):
        return {"role": "assistant", "content": messages[0]["content"]}
    return {"role": "assistant", "content": "Based on the documents: " + str(last.get("content", ""))[:500]}


@app.get("/api/tags")
def tags():
    return {"models": [{"name": "qwen2.5:7b"}]}


@app.post("/api/chat")
def chat(body: dict):
    return {"model": body.get("model"), "message": naive_reply(body["messages"]), "done": True}
