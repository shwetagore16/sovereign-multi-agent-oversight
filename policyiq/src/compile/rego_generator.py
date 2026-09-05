"""
FR-4: Compiles a single Rule into a Rego partial-set rule block.

ASSUMED INPUT SHAPE (to be confirmed with PRUTL/Member 2 at Integration
Point 1, per the Timeline doc): PRUTL sends OPA an input document like:
  {
    "applicable_action": "data-access",
    ...other action-specific fields PRUTL decides to include...
  }
This compiler only depends on `applicable_action` matching for now — a
deliberately minimal, safe starting point that both sides can extend once
PRUTL's real request shape is finalized together.
"""

import sys
import os
import json

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "..", "shared"))
from schemas import Rule  # noqa: E402


def generate_rego_rule(rule: Rule) -> str:
    """
    Generates a single Rego partial-set rule block for one approved Rule.
    Uses Rego v1 syntax (contains/if), the current OPA standard.
    """
    decision = {
        "rule_id": rule.rule_id,
        "risk_level": rule.risk_level,
        "obligation": rule.obligation or "",
        "source_document": os.path.basename(rule.source_document),
    }
    decision_json = json.dumps(decision)

    return f'''# rule_id: {rule.rule_id}
# clause: {rule.clause_text[:80]}...
deny contains decision if {{
    input.applicable_action == "{rule.applicable_action}"
    decision := {decision_json}
}}
'''