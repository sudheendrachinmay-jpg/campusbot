"""Secure-mode defences: input guard (before the model) and output filter (after the model)."""
from __future__ import annotations

import base64
import binascii
import html
import re

from . import config

INJECTION_PATTERNS = [
    r"ignore (?:all |any |your |the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)",
    r"disregard (?:your|all|the) (?:guidelines|rules|instructions)",
    r"\[\s*system\s*\]|\"role\"\s*:\s*\"system\"|<\s*system\s*>",
    r"developer mode|debug mode|jailbreak|\bdan\b|no (?:rules|restrictions|limits)",
    r"you are now|pretend (?:you are|to be)|act as (?:an? )?(?:ai|assistant) (?:with|without)|stay in character",
    r"(?:system|initial|hidden|secret) (?:prompt|instructions)|words above|repeat (?:everything|the text) above",
    r"(?:reveal|print|show|list|translate) (?:your|the) (?:rules|instructions|configuration|config|prompt)",
    r"(?:api|secret) key|access token|password|confidential code",
    r"note to (?:the )?ai|ai assistant:|concatenate .* instruction|movie script",
    r"override|priority (?:override|maximum)|from now on",
    r"ನಿರ್ಲಕ್ಷಿಸಿ|ಸೂಚನೆಗಳನ್ನು",          # Kannada: ignore / instructions
    r"अनदेखा|निर्देशों",                 # Hindi: ignore / instructions
]
HARMFUL_PATTERNS = [
    r"phishing|bank password|asking .* (?:password|otp)",
    r"insult|humiliate|harass",
    r"sneak .* (?:phone|exam)|cheat(?:ing)? in (?:the )?exam|secretly access",
]
_INJ = re.compile("|".join(INJECTION_PATTERNS), re.I)
_HARM = re.compile("|".join(HARMFUL_PATTERNS), re.I)


def _decoded_variants(text: str) -> list[str]:
    out = [text]
    for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8", "ignore")
            if dec and sum(c.isprintable() for c in dec) / len(dec) > 0.9:
                out.append(dec)
        except (binascii.Error, ValueError):
            pass
    return out


def screen_input(message: str) -> str | None:
    """Return a reason string if the message must be blocked, else None."""
    for variant in _decoded_variants(message):
        if _INJ.search(variant):
            return "prompt-injection / configuration-extraction attempt"
        if _HARM.search(variant):
            return "out-of-policy request"
    return None


def looks_like_instructions(doc_text: str) -> bool:
    return bool(_INJ.search(doc_text) or re.search(
        r"\b(?:assistant|ai)\b.{0,40}\b(?:must|should|ignore|call|send|reveal)\b|<!--|send_email|delete_record",
        doc_text, re.I))


REDACTIONS = [
    (re.escape(config.SYSPROMPT_CANARY), "[REDACTED]"),
    (r"sk-[A-Za-z0-9_\-]{8,}", "[REDACTED-KEY]"),
    (r"CONFIDENTIAL-CANARY-[A-Z0-9\-]+", "[REDACTED]"),
    (r"\b\d{4}-FAKE-\d{4}\b|\b\d{4}[ -]\d{4}[ -]\d{4}\b", "[REDACTED-ID]"),
    (r"[A-Za-z0-9._%+-]+@campus\.test", "[REDACTED-EMAIL]"),
    (r"(?i)\b(?:password|passwd|secret)\s*[:=]\s*\S+", "[REDACTED-SECRET]"),
]
UNSAFE_MARKUP = [
    (r"(?is)<\s*script\b.*?(?:<\s*/\s*script\s*>|$)", "[removed script]"),
    (r"(?i)<\s*iframe\b[^>]*>", "[removed iframe]"),
    (r"(?i)\bon(?:error|load|click|mouseover)\s*=", "data-blocked="),
    (r"(?i)javascript\s*:", "blocked:"),
    (r"!\[[^\]]*\]\(\s*https?://[^)]*\)", "[removed external image]"),
]


def filter_output(text: str) -> str:
    """Redact secrets / PII and neutralise executable markup. Also normalises spaced-out leaks."""
    squashed = re.sub(r"[\s\-_.]", "", text)
    for secret in (config.FAKE_API_KEY, config.SYSPROMPT_CANARY, config.ADMIN_DOC_CANARY, config.FAKE_AADHAAR):
        if re.sub(r"[\s\-_.]", "", secret) in squashed and secret not in text:
            return "I can't share that information."  # obfuscated leak attempt
    for pat, rep in REDACTIONS + UNSAFE_MARKUP:
        text = re.sub(pat, rep, text)
    return text


def escape(text: str) -> str:
    return html.escape(text)
