"""
Manual verification script — runs the full extraction pipeline
(ingest -> heuristics -> LLM structuring -> Rule objects) on a real
fixture document.
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from ingest.loader import load_document
from extract.extractor import extract_rules_from_text

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "tests", "fixtures", "gdpr_excerpt.html"
)


def main():
    text = load_document(FIXTURE_PATH)
    rules = extract_rules_from_text(text, source_document=FIXTURE_PATH)

    print(f"Extracted {len(rules)} rule(s):\n")
    for rule in rules:
        print("-" * 70)
        print(f"rule_id:           {rule.rule_id}")
        print(f"subject:           {rule.subject}")
        print(f"condition:         {rule.condition}")
        print(f"obligation:        {rule.obligation}")
        print(f"risk_level:        {rule.risk_level}")
        print(f"applicable_action: {rule.applicable_action}")
        print(f"status:            {rule.status}")


if __name__ == "__main__":
    main()