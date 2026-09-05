"""
FR-7: Human sign-off queue.
A rule is not enforceable by PRUTL until a human explicitly approves it.
This module implements the DRAFT -> PENDING_REVIEW -> ACTIVE/REJECTED
state transitions.
"""

from datetime import datetime, timezone
from typing import List, Optional
import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "..", "shared"))
from schemas import Rule, RuleStatus  # noqa: E402

from . import store


class ReviewError(Exception):
    """Raised on invalid state transitions or missing rules."""
    pass


def submit_for_review(rule_id: str) -> Rule:
    """DRAFT -> PENDING_REVIEW. Called once extraction produces a rule."""
    rule = store.get_rule(rule_id)
    if rule is None:
        raise ReviewError(f"No such rule: {rule_id}")
    if rule.status != RuleStatus.DRAFT:
        raise ReviewError(f"Rule {rule_id} is not in DRAFT state (currently {rule.status})")

    rule.status = RuleStatus.PENDING_REVIEW
    rule.updated_at = datetime.now(timezone.utc)
    store.update_rule(rule)
    return rule


def list_pending() -> List[Rule]:
    """Returns all rules awaiting human sign-off."""
    return store.list_rules(status=RuleStatus.PENDING_REVIEW)


def approve_rule(rule_id: str, reviewed_by: str) -> Rule:
    """PENDING_REVIEW -> ACTIVE. This is the FR-7 human sign-off gate."""
    rule = store.get_rule(rule_id)
    if rule is None:
        raise ReviewError(f"No such rule: {rule_id}")
    if rule.status != RuleStatus.PENDING_REVIEW:
        raise ReviewError(f"Rule {rule_id} is not pending review (currently {rule.status})")

    rule.status = RuleStatus.ACTIVE
    rule.reviewed_by = reviewed_by
    rule.updated_at = datetime.now(timezone.utc)
    store.update_rule(rule)
    return rule


def reject_rule(rule_id: str, reviewed_by: str, reason: Optional[str] = None) -> Rule:
    """PENDING_REVIEW -> REJECTED."""
    rule = store.get_rule(rule_id)
    if rule is None:
        raise ReviewError(f"No such rule: {rule_id}")
    if rule.status != RuleStatus.PENDING_REVIEW:
        raise ReviewError(f"Rule {rule_id} is not pending review (currently {rule.status})")

    rule.status = RuleStatus.REJECTED
    rule.reviewed_by = reviewed_by
    rule.updated_at = datetime.now(timezone.utc)
    store.update_rule(rule)
    return rule