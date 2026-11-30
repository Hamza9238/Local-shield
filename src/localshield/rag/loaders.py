"""Document loaders: PDF, DOCX, Markdown, TXT, CSV, HTML. Hardened against oversized / hostile files."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from html.parser import HTMLParser
from pathlib import PurePath

MAX_DOCX_UNCOMPRESSED = 60 * 1024 * 1024


class LoaderError(ValueError):
    """Unsupported or unreadable document."""


def safe_filename(name: str) -> str:
    """Strip any path components / control characters from an uploaded filename."""
    base = PurePath(name.replace("\\", "/")).name
    base = re.sub(r"[^A-Za-z0-9._\- ]", "_", base).strip(" .")
    return base[:150] or "document"


class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "noscript", "template", "svg"}
    _BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "table"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._SKIP:
            self._skip += 1
        elif tag in self._BLOCK:
            self.parts.append("\n")
        if tag in {"h1", "h2", "h3"}:
            self.parts.append("# ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        elif tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def _html(data: bytes) -> str:
    p = _TextExtractor()
    p.feed(data.decode("utf-8", errors="replace"))
    return re.sub(r"\n{3,}", "\n\n", "".join(p.parts)).strip()


def _csv(data: bytes) -> str:
    text = data.decode("utf-8-sig", errors="replace")
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return ""
    header, body = rows[0], rows[1:]
    return "\n".join("; ".join(f"{h}: {v}" for h, v in zip(header, r, strict=False)) for r in body)


def _docx(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > MAX_DOCX_UNCOMPRESSED:
                raise LoaderError("DOCX too large when decompressed")
            xml = z.read("word/document.xml").decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError) as e:
        raise LoaderError("not a valid DOCX file") from e
    xml = re.sub(r"</w:p>", "\n", xml)
    xml = re.sub(r"<w:tab/>", "\t", xml)
    xml = re.sub(r"<[^>]+>", "", xml)
    import html

    return re.sub(r"\n{3,}", "\n\n", html.unescape(xml)).strip()


def _pdf(data: bytes, parser: str) -> str:
    if parser == "docling":
        try:
            from docling.document_converter import DocumentConverter  # type: ignore[import-not-found]
        except ImportError as e:
            raise LoaderError("pdf_parser=docling requires docling to be installed") from e
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".pdf") as tmp:
            tmp.write(data)
            tmp.flush()
            return DocumentConverter().convert(tmp.name).document.export_to_markdown()
    try:
        import fitz  # type: ignore[import-not-found]  # pymupdf
    except ImportError as e:
        raise LoaderError("PDF support requires `pip install localshield[docs]` (pymupdf)") from e
    try:
        with fitz.open(stream=data, filetype="pdf") as doc:
            return "\n\n".join(page.get_text() for page in doc).strip()
    except Exception as e:  # noqa: BLE001
        raise LoaderError(f"unreadable PDF: {e.__class__.__name__}") from e


def load_document(data: bytes, filename: str, *, pdf_parser: str = "pymupdf") -> str:
    ext = PurePath(filename).suffix.lower()
    if ext in {".md", ".markdown", ".txt"}:
        return data.decode("utf-8", errors="replace").strip()
    if ext in {".html", ".htm"}:
        return _html(data)
    if ext == ".csv":
        return _csv(data)
    if ext == ".docx":
        return _docx(data)
    if ext == ".pdf":
        return _pdf(data, pdf_parser)
    raise LoaderError(f"unsupported file type '{ext}'")
