"""
FR-7: In-memory rule store.

This is a placeholder system-of-record for the MVP phase. Per the Tools &
Tech Stack doc, PostgreSQL is the eventual system of record — this module
exists so the rest of PolicyIQ has a stable interface to code against now,
and gets swapped for real Postgres persistence later without changing
callers (ingest, review, compile all just import from here).
"""

from typing import Dict, List, Optional
import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "..", "shared"))
from schemas import Rule, RuleStatus  # noqa: E402


_rules: Dict[str, Rule] = {}


def add_rule(rule: Rule) -> None:
    """Adds or overwrites a rule by rule_id."""
    _rules[rule.rule_id] = rule


def add_rules(rules: List[Rule]) -> None:
    for rule in rules:
        add_rule(rule)


def get_rule(rule_id: str) -> Optional[Rule]:
    return _rules.get(rule_id)


def list_rules(status: Optional[RuleStatus] = None) -> List[Rule]:
    if status is None:
        return list(_rules.values())
    return [r for r in _rules.values() if r.status == status]


def update_rule(rule: Rule) -> None:
    """Replaces the stored rule (e.g. after status change or edit)."""
    _rules[rule.rule_id] = rule


def clear_all() -> None:
    """Testing/dev utility — wipes the store."""
    _rules.clear()