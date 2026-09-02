"""
FR-1: Ingest policy documents in PDF form.
Extracts raw text from a PDF using PyMuPDF (fitz).
"""

import fitz  # PyMuPDF


def extract_text_from_pdf(file_path: str) -> str:
    """
    Extracts all text from a PDF file, page by page.

    Args:
        file_path: path to the .pdf file.

    Returns:
        Full extracted text, pages joined by double newlines.

    Raises:
        FileNotFoundError: if the path doesn't exist.
        ValueError: if the file can't be opened as a PDF.
    """
    try:
        doc = fitz.open(file_path)
    except FileNotFoundError:
        raise
    except Exception as e:
        raise ValueError(f"Could not open '{file_path}' as a PDF: {e}")

    pages_text = []
    for page_num, page in enumerate(doc):
        text = page.get_text()
        pages_text.append(text)

    doc.close()
    return "\n\n".join(pages_text)