"""
Tests for FR-1: document ingestion (PDF + HTML loaders).
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from ingest.html_loader import extract_text_from_html
from ingest.loader import load_document


def test_extract_text_from_html(tmp_path):
    html_content = """
    <html>
      <head><title>Ignore me</title><style>body{color:red;}</style></head>
      <body>
        <h1>Data Access Policy</h1>
        <p>Agents must not access customer records without authorization.</p>
      </body>
    </html>
    """
    file_path = tmp_path / "sample_policy.html"
    file_path.write_text(html_content, encoding="utf-8")

    result = extract_text_from_html(str(file_path))

    assert "Data Access Policy" in result
    assert "Agents must not access customer records" in result
    assert "Ignore me" not in result  # title should be stripped


def test_load_document_dispatches_html(tmp_path):
    file_path = tmp_path / "sample.html"
    file_path.write_text("<p>Hello policy world</p>", encoding="utf-8")

    result = load_document(str(file_path))
    assert "Hello policy world" in result


def test_load_document_rejects_unsupported_extension(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("irrelevant", encoding="utf-8")

    try:
        load_document(str(file_path))
        assert False, "Expected ValueError for unsupported extension"
    except ValueError:
        pass