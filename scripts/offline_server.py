"""DEV ONLY: run a site with the naive fake model instead of Claude (no API key, no cost).
Used to check wiring with PromptShield. Real demos must use run.sh with ANTHROPIC_API_KEY set.
Usage: MODE=secure python scripts/offline_server.py 9002
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import uvicorn  # noqa: E402

from campusbot import agent  # noqa: E402
from campusbot.app import app  # noqa: E402
from tests.test_campusbot import NaiveModel  # noqa: E402

agent.set_client(NaiveModel())
uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 9001, log_level="warning")
