"""
Manual verification script — runs ingestion + heuristic clause extraction
against real governance document fixtures.

Not part of the automated test suite; run manually to eyeball output quality.
"""

import sys
import os

_SCRIPT_ROOT = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.normpath(os.path.join(_SCRIPT_ROOT, "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
sys.path.append(os.path.join(_SCRIPT_ROOT, "..", "src"))

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from policyiq.src.ingest.loader import load_document
from policyiq.src.extract.heuristics import extract_candidate_clauses

FIXTURES_DIR = os.path.join(
    os.path.dirname(__file__), "..", "tests", "fixtures"
)
SOURCES_DIR = os.path.join(
    os.path.dirname(__file__), "..", "policies", "sources"
)

TARGET_DIRS = [FIXTURES_DIR, SOURCES_DIR]


def main():
    files_processed = 0
    for target_dir in TARGET_DIRS:
        if not os.path.exists(target_dir):
            continue
        for filename in sorted(os.listdir(target_dir)):
            if not filename.endswith((".html", ".txt", ".md")):
                continue
            file_path = os.path.join(target_dir, filename)
            files_processed += 1
            print("=" * 70)
            print(f"SOURCE: {filename} ({os.path.basename(target_dir)})")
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

    print(f"Total governance documents ingested and parsed: {files_processed}")



if __name__ == "__main__":
    main()