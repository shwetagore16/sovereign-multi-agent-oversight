"""
End-to-end demonstration script for PolicyIQ.
Runs the full pipeline against a real document, without needing the
FastAPI server running — calls the underlying functions directly.

This is what "PDF/HTML in, GET /rules out" (Timeline doc, Weeks 2-4)
looks like when it actually works, in one script.
"""

import sys
import os

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Ensure the project root is on sys.path so policyiq.src.* resolves
_SCRIPT_ROOT = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.normpath(os.path.join(_SCRIPT_ROOT, "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
# Also add policyiq/src for any remaining bare-module fallbacks
sys.path.append(os.path.join(_SCRIPT_ROOT, "..", "src"))

from policyiq.src.ingest.loader import load_document
from policyiq.src.extract.extractor import extract_rules_from_text
from policyiq.src.review import store, queue
from policyiq.src.compile.bundle_compiler import compile_bundle

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "tests", "fixtures", "eu_ai_act_article9.html"
)


def main():
    print("=" * 70)
    print("POLICYIQ — END-TO-END PIPELINE DEMONSTRATION")
    print("=" * 70)

    store.clear_all()

    # Step 1: Ingest
    print("\n[1/5] Ingesting document...")
    text = load_document(FIXTURE_PATH)
    print(f"    [OK] Extracted {len(text)} characters of raw text")

    # Step 2: Extract (heuristics + LLM)
    print("\n[2/5] Extracting candidate rules (heuristics + LLM)...")
    rules = extract_rules_from_text(text, source_document=FIXTURE_PATH)
    store.add_rules(rules)
    print(f"    [OK] Extracted {len(rules)} candidate rule(s), all status=DRAFT")

    # Step 3: Submit for review
    print("\n[3/5] Submitting rules for human review (FR-7)...")
    for rule in rules:
        queue.submit_for_review(rule.rule_id)
    pending = queue.list_pending()
    print(f"    [OK] {len(pending)} rule(s) now PENDING_REVIEW")

    # Step 4: Simulate human approval of the first rule
    print("\n[4/5] Approving first rule (simulating human sign-off)...")
    first_rule = pending[0]
    approved = queue.approve_rule(first_rule.rule_id, reviewed_by="demo-script")
    print(f"    [OK] Rule '{approved.rule_id}' is now ACTIVE (reviewed_by={approved.reviewed_by})")

    # Step 5: Compile to Rego
    print("\n[5/5] Compiling ACTIVE rules into a Rego bundle (FR-4/FR-6)...")
    from schemas import RuleStatus
    active_rules = store.list_rules(status=RuleStatus.ACTIVE)
    metadata = compile_bundle(active_rules)
    print(f"    [OK] Compiled bundle version {metadata['version']} -> {metadata['bundle_path']}")

    print("\n" + "=" * 70)
    print("PIPELINE COMPLETE — PDF/HTML in, verified Rego bundle out.")
    print("=" * 70)


if __name__ == "__main__":
    main()