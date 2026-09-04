"""
FR-2: Heuristic clause extraction.
Scans raw policy text and pulls out sentences/clauses that contain
obligation language — the first, cheap pass before LLM structuring.
"""

import re
from typing import List

# Phrases that signal a clause is a binding rule, not just descriptive text.
# Split into two tiers: hard legal obligation language (EU AI Act, GDPR-style),
# and softer guidance-style passive obligation phrasing (NIST-style frameworks).
OBLIGATION_MARKERS = [
    # Hard obligation (law/regulation style)
    r"\bshall\b",
    r"\bshall not\b",
    r"\bmust\b",
    r"\bmust not\b",
    r"\bis prohibited\b",
    r"\bare prohibited\b",
    r"\brequired to\b",
    r"\bis required\b",
    r"\bare required\b",

    # Soft obligation / recommendation (guidance/framework style, e.g. NIST)
    r"\bshould\b",
    r"\bshould not\b",

    # Passive normative statements common in framework documents —
    # e.g. "Legal and regulatory requirements ... are understood, managed, and documented."
    r"\bare (understood|managed|documented|integrated|established|implemented|maintained|in place)\b",
    r"\bis (understood|managed|documented|integrated|established|implemented|maintained)\b",
]

_OBLIGATION_PATTERN = re.compile("|".join(OBLIGATION_MARKERS), re.IGNORECASE)

# Basic sentence splitter — good enough for clause-level text.
_SENTENCE_SPLIT_PATTERN = re.compile(r"(?<=[.;])\s+(?=[A-Z(])")


def split_into_sentences(text: str) -> List[str]:
    """Splits raw text into rough sentence/clause units."""
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return []
    sentences = _SENTENCE_SPLIT_PATTERN.split(text)
    return [s.strip() for s in sentences if s.strip()]


def extract_candidate_clauses(text: str) -> List[str]:
    """
    Returns only the sentences that contain obligation language —
    i.e. candidates likely to be actual rules, not descriptive prose.
    """
    sentences = split_into_sentences(text)
    return [s for s in sentences if _OBLIGATION_PATTERN.search(s)]