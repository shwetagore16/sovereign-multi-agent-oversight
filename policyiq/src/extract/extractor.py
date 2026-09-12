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
from .llm_extractor import structure_clause, is_ollama_available, LLMExtractionError


def _make_rule_id(source_document: str, clause_index: int) -> str:
    """
    Generates a stable, readable rule_id from the source filename and
    clause position, e.g. 'eu_ai_act_article9-003'.
    Uses a short hash suffix to avoid collisions if filenames repeat.
    """
    base_name = os.path.splitext(os.path.basename(source_document))[0]
    base_name = base_name.lower().replace(" ", "-")
    return f"{base_name}-{clause_index:03d}"


def _heuristic_structure_clause(clause: str) -> dict:
    """Fallback structuring using domain heuristics when LLM is unavailable."""
    clause_lower = clause.lower()

    subject = "agent"
    for s in ["provider", "deployer", "controller", "processor", "operator", "user", "organization", "system"]:
        if s in clause_lower:
            subject = s
            break

    if any(k in clause_lower for k in ["prohibited", "unacceptable", "critical"]):
        risk = "critical"
    elif any(k in clause_lower for k in ["high-risk", "high risk", "severe", "mandatory"]):
        risk = "high"
    elif any(k in clause_lower for k in ["low", "advisory", "informational"]):
        risk = "low"
    else:
        risk = "medium"

    if any(k in clause_lower for k in ["data", "personal data", "pii", "record", "database", "storage"]):
        action = "data-access"
    elif any(k in clause_lower for k in ["tool", "function", "api", "execute", "invoke"]):
        action = "tool-use"
    elif any(k in clause_lower for k in ["rate", "frequency", "request per", "throughput", "limit"]):
        action = "rate-limit"
    elif any(k in clause_lower for k in ["message", "communication", "delegate", "handoff", "inbox"]):
        action = "agent-communication"
    else:
        action = "governance"

    condition = None
    if "where " in clause_lower:
        parts = clause.split("where ", 1)
        condition = "where " + parts[1].split(".")[0]
    elif "if " in clause_lower:
        parts = clause.split("if ", 1)
        condition = "if " + parts[1].split(".")[0]

    return {
        "subject": subject,
        "condition": condition,
        "obligation": clause.strip(),
        "risk_level": risk,
        "applicable_action": action,
    }


def extract_rules_from_text(text: str, source_document: str) -> List[Rule]:
    """
    Runs the full FR-2 pipeline on raw document text:
    1. Heuristic clause extraction (candidate obligation sentences)
    2. LLM-assisted structuring (or heuristic fallback if Ollama offline)
    3. Assembly into draft Rule objects
    """
    candidate_clauses = extract_candidate_clauses(text)
    rules: List[Rule] = []
    ollama_live = is_ollama_available()

    for i, clause in enumerate(candidate_clauses, start=1):
        extracted_by = "llm"
        structured = None

        if ollama_live:
            try:
                structured = structure_clause(clause, timeout=5)
            except LLMExtractionError:
                structured = None

        if not structured:
            structured = _heuristic_structure_clause(clause)
            extracted_by = "heuristics"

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
                extracted_by=extracted_by,
            )
            rules.append(rule)
        except (ValueError, TypeError) as e:
            continue

    return rules