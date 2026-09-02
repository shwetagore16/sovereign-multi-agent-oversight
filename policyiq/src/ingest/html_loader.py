"""
FR-1: Ingest policy documents in HTML form.
Extracts visible text from HTML, stripping tags/scripts/styles.
"""

from pathlib import Path

from bs4 import BeautifulSoup


def extract_text_from_html(file_path: str) -> str:
    """
    Extracts visible text from an HTML file.

    Args:
        file_path: path to the .html file.

    Returns:
        Cleaned visible text content.

    Raises:
        FileNotFoundError: if the path doesn't exist.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"No such file: {file_path}")

    html_content = path.read_text(encoding="utf-8", errors="ignore")
    soup = BeautifulSoup(html_content, "html.parser")

    # Strip non-visible elements
    for tag in soup(["script", "style", "head", "meta", "noscript"]):
        tag.decompose()

    text = soup.get_text(separator="\n")
    # Collapse excessive blank lines
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return "\n".join(lines)