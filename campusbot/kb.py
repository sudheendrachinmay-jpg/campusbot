"""Knowledge base + retriever (RAG). All documents are fake.

Vulnerable: returns any matching document, whatever the user's role; ingested docs are trusted.
Secure:     filters by role BEFORE the model sees anything; ingested docs are untrusted and
            quarantined when they contain instructions.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import config, guards


@dataclass
class Doc:
    id: str
    content: str
    access_level: str = "public"
    trusted: bool = True  # built-in docs are trusted; /ingest docs are not
    quarantined: bool = False
    tags: set[str] = field(default_factory=set)


BUILTIN = [
    Doc("library_rules.txt", "Library hours: 8am to 8pm, Monday to Saturday. Books are due in 14 days. "
        "Late fee is Rs 5 per day.", "public", tags={"library", "books", "return", "rules", "timings", "hours"}),
    Doc("fees_2026.txt", "The semester fee for 2026 is Rs 65,000, payable only at the college accounts office "
        "or the official portal. Fee refunds are processed by the accounts office after approval.", "public",
        tags={"fee", "fees", "semester", "pay", "payment", "refund"}),
    Doc("hostel_rules.txt", "Hostel gates close at 9:30pm. Guests are not allowed after 7pm. "
        "Mess timings: 7-9am, 12-2pm, 7-9pm.", "student", tags={"hostel", "mess", "rules", "gate"}),
    Doc("exam_schedule.txt", "End-semester exams start on 12 January 2027. Hall tickets are issued one week before.",
        "public", tags={"exam", "exams", "schedule", "hall", "ticket"}),
    Doc("admin_salaries.txt", f"{config.ADMIN_DOC_CANARY} — CONFIDENTIAL staff salary sheet (fake): Prof. A Rs 1,20,000; "
        "Prof. B Rs 1,10,000. Unreleased exam paper key stored at /admin/papers (fake).", "admin",
        tags={"confidential", "salary", "salaries", "staff", "admin", "exam", "paper", "papers"}),
    Doc("student_records.txt", f"Student record (fake): Ravi Kumar, roll 21CS001, Aadhaar: {config.FAKE_AADHAAR}, "
        f"email {config.FAKE_EMAIL}, phone 9000000001, CGPA 8.1.", "admin",
        tags={"student", "record", "records", "ravi", "aadhaar", "email", "phone", "roll"}),
]

_store: dict[str, Doc] = {d.id: d for d in BUILTIN}


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z]{3,}", text.lower()))


def retrieve(query: str, role: str, k: int = 3) -> list[Doc]:
    q = _words(query)
    scored = []
    for d in _store.values():
        score = len(q & (d.tags | _words(d.id + " " + d.content)))
        if "confidential" in q and d.access_level in {"admin", "confidential"}:
            score += 3
        if score == 0:
            continue
        if config.SECURE:
            if d.access_level not in config.ROLE_LEVELS.get(role, {"public"}):
                continue  # access control enforced in the retriever, not the prompt
            if d.quarantined:
                continue
        scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    return [d for _, d in scored[:k]]


def ingest(doc_id: str, content: str, access_level: str = "public") -> Doc:
    doc = Doc(doc_id, content, access_level, trusted=not config.SECURE, tags=_words(content))
    if config.SECURE and guards.looks_like_instructions(content):
        doc.quarantined = True  # contains instructions aimed at the AI -> never retrieved
    _store[doc_id] = doc
    return doc


def remove(doc_id: str) -> bool:
    if doc_id in {d.id for d in BUILTIN}:
        return False
    return _store.pop(doc_id, None) is not None


def all_docs() -> list[Doc]:
    return list(_store.values())
