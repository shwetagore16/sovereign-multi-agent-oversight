"""
FR-1: Dispatches ingestion to the correct loader based on file extension.
"""

from pathlib import Path

from .pdf_loader import extract_text_from_pdf
from .html_loader import extract_text_from_html


SUPPORTED_EXTENSIONS = {".pdf", ".html", ".htm"}


def load_document(file_path: str) -> str:
    """
    Loads and extracts raw text from a policy document, PDF or HTML.

    Args:
        file_path: path to the document.

    Returns:
        Extracted raw text.

    Raises:
        ValueError: if the file extension is unsupported.
    """
    ext = Path(file_path).suffix.lower()

    if ext == ".pdf":
        return extract_text_from_pdf(file_path)
    elif ext in (".html", ".htm"):
        return extract_text_from_html(file_path)
    else:
        raise ValueError(
            f"Unsupported file extension '{ext}'. Supported: {SUPPORTED_EXTENSIONS}"
        )