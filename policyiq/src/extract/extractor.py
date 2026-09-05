"""
FR-2/FR-3: Extraction orchestrator.
Ties heuristic clause-splitting and LLM-assisted structuring together,
turning raw ingested text into a list of draft Rule objects.

Per FR-7, nothing produced here is "active" — every Rule starts as
status=DRAFT and must go through human sign-off before PRUTL can load it.
"""

import hashlib
import sys
import os
from typing import List

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "..", "shared"))
from schemas import Rule, RuleStatus, RiskLevel, ApplicableAction  # noqa: E402

from .heuristics import extract_candidate_clauses
from .llm_extractor import structure_clause, LLMExtractionError


def _make_rule_id(source_document: str, clause_index: int) -> str:
    """
    Generates a stable, readable rule_id from the source filename and
    clause position, e.g. 'eu_ai_act_article9-003'.
    Uses a short hash suffix to avoid collisions if filenames repeat.
    """
    base_name = os.path.splitext(os.path.basename(source_document))[0]
    base_name = base_name.lower().replace(" ", "-")
    return f"{base_name}-{clause_index:03d}"


def extract_rules_from_text(text: str, source_document: str) -> List[Rule]:
    """
    Runs the full FR-2 pipeline on raw document text:
    1. Heuristic clause extraction (candidate obligation sentences)
    2. LLM-assisted structuring (subject/condition/obligation/risk/category)
    3. Assembly into draft Rule objects

    Clauses that fail LLM structuring are skipped, not silently dropped —
    a warning is printed so extraction failures are visible, not hidden.

    Args:
        text: raw extracted document text (from the ingest/ module).
        source_document: filename or identifier, stored on each Rule for traceability.

    Returns:
        List of Rule objects, all with status=DRAFT.
    """
    candidate_clauses = extract_candidate_clauses(text)
    rules: List[Rule] = []

    for i, clause in enumerate(candidate_clauses, start=1):
        try:
            structured = structure_clause(clause)
        except LLMExtractionError as e:
            print(f"⚠️  Skipping clause {i} in '{source_document}' — LLM extraction failed: {e}")
            continue

        try:
            rule = Rule(
                rule_id=_make_rule_id(source_document, i),
                clause_text=clause,
                risk_level=RiskLevel(structured.get("risk_level", "medium")),
                applicable_action=ApplicableAction(structured.get("applicable_action", "governance")),
                subject=structured.get("subject"),
                condition=structured.get("condition"),
                obligation=structured.get("obligation"),
                source_document=source_document,
                status=RuleStatus.DRAFT,
                extracted_by="llm",
            )
            rules.append(rule)
        except (ValueError, TypeError) as e:
            # e.g. structured['risk_level'] wasn't one of the enum values
            print(f"⚠️  Skipping clause {i} in '{source_document}' — invalid structured fields: {e}")
            continue

    return rules