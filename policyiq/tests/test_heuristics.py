"""
Tests for FR-2 heuristic clause extraction.
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from extract.heuristics import extract_candidate_clauses, split_into_sentences


def test_split_into_sentences_basic():
    text = "This is one sentence. This is another sentence."
    result = split_into_sentences(text)
    assert len(result) == 2


def test_extract_candidate_clauses_finds_shall():
    text = (
        "This document describes general context. "
        "Providers shall establish a risk management system. "
        "This is just background information."
    )
    result = extract_candidate_clauses(text)
    assert len(result) == 1
    assert "shall establish" in result[0]


def test_extract_candidate_clauses_finds_prohibited():
    text = "The processing of biometric data for this purpose is prohibited."
    result = extract_candidate_clauses(text)
    assert len(result) == 1


def test_extract_candidate_clauses_ignores_descriptive_text():
    text = "This section provides an overview of the framework."
    result = extract_candidate_clauses(text)
    assert len(result) == 0


def test_extract_candidate_clauses_finds_passive_framework_style():
    text = (
        "Legal and regulatory requirements involving AI are understood, "
        "managed, and documented. This is background text with no obligation."
    )
    result = extract_candidate_clauses(text)
    assert len(result) == 1
    assert "are understood" in result[0]