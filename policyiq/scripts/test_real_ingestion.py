"""
Manual verification script — runs ingestion + heuristic clause extraction
against real governance document fixtures.

Not part of the automated test suite; run manually to eyeball output quality.
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from ingest.loader import load_document
from extract.heuristics import extract_candidate_clauses

FIXTURES_DIR = os.path.join(
    os.path.dirname(__file__), "..", "tests", "fixtures"
)

FIXTURE_FILES = [
    "eu_ai_act_article9.html",
    "gdpr_excerpt.html",
    "nist_ai_rmf_excerpt.html",
]


def main():
    for filename in FIXTURE_FILES:
        file_path = os.path.join(FIXTURES_DIR, filename)

        if not os.path.exists(file_path):
            print(f"⚠️  MISSING: {filename} — skipping\n")
            continue

        print("=" * 70)
        print(f"SOURCE: {filename}")
        print("=" * 70)

        try:
            text = load_document(file_path)
            clauses = extract_candidate_clauses(text)

            print(f"Found {len(clauses)} candidate clause(s):\n")
            for i, clause in enumerate(clauses, start=1):
                print(f"  [{i}] {clause}\n")

        except Exception as e:
            print(f"❌ ERROR processing {filename}: {e}")

        print("\n")


if __name__ == "__main__":
    main()