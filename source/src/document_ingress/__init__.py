# TUNABLE PARAMETERS

"""Local, byte-only document admission. No model or file-selection capabilities."""

from .pdf import PdfError, PdfExtraction, decode_pdf_attachment, extract_pdf

__all__ = ["PdfError", "PdfExtraction", "decode_pdf_attachment", "extract_pdf"]
