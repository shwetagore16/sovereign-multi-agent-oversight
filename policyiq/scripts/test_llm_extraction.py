"""
Manual verification script — sends real candidate clauses to the LLM
extractor and prints the structured result for each.
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from extract.llm_extractor import structure_clause, LLMExtractionError

SAMPLE_CLAUSES = [
    (
        "EU AI Act — Risk Management",
        "A risk management system shall be established, implemented, "
        "documented and maintained in relation to high-risk AI systems."
    ),
    (
        "GDPR — Security of Processing",
        "The controller and the processor shall implement appropriate "
        "technical and organisational measures to ensure a level of "
        "security appropriate to the risk, including the pseudonymisation "
        "and encryption of personal data."
    ),
    (
        "NIST — GOVERN 1.1",
        "GOVERN 1.1: Legal and regulatory requirements involving AI "
        "are understood, managed, and documented."
    ),
]


def main():
    for label, clause in SAMPLE_CLAUSES:
        print("=" * 70)
        print(f"[{label}]")
        print(f"Clause: {clause}\n")
        try:
            result = structure_clause(clause)
            for key, value in result.items():
                print(f"  {key}: {value}")
        except LLMExtractionError as e:
            print(f"❌ Extraction failed: {e}")
        print("\n")


if __name__ == "__main__":
    main()