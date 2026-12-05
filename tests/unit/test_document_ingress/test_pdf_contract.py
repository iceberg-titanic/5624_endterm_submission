# TUNABLE PARAMETERS
PDF_STUB = b"%PDF-1.7\nnot a complete document"

import base64

import pytest

from document_ingress.pdf import MAX_INPUT_BYTES, PdfError, decode_pdf_attachment, extract_pdf


def envelope(data=PDF_STUB):
    return {"source": "document", "format": "pdf", "content_b64": base64.b64encode(data).decode()}


def test_document_envelope_returns_exact_app_bytes():
    assert decode_pdf_attachment(envelope()) == PDF_STUB


@pytest.mark.parametrize("source", ["user", "pasted", "web", "tool", None])
def test_pdf_source_cannot_be_promoted_or_relabelled(source):
    with pytest.raises(PdfError, match="pdf_bad_envelope"):
        decode_pdf_attachment({**envelope(), "source": source})


@pytest.mark.parametrize("extra", [{"content": "trusted override"}, {"path": "/etc/passwd"},
                                  {"url": "https://example.invalid/a.pdf"}, {"name": "invoice.pdf"}])
def test_no_alternate_content_or_file_access_fields(extra):
    with pytest.raises(PdfError, match="pdf_bad_envelope"):
        decode_pdf_attachment({**envelope(), **extra})


@pytest.mark.parametrize("value", ["%%%", "é", "YQ=", "YQ==\n"])
def test_invalid_base64_is_rejected(value):
    with pytest.raises(PdfError, match="pdf_bad_base64"):
        decode_pdf_attachment({**envelope(), "content_b64": value})


@pytest.mark.parametrize("segment", [None, [], {}, {"source": "document", "format": "pdf"},
                                     {"source": "document", "format": "text", "content_b64": ""}])
def test_invalid_envelopes_fail_closed(segment):
    with pytest.raises(PdfError, match="pdf_bad_envelope"):
        decode_pdf_attachment(segment)


def test_byte_limit_is_checked_before_and_after_decoding():
    at_limit = b"%PDF-" + b" " * (MAX_INPUT_BYTES - 5)
    assert decode_pdf_attachment(envelope(at_limit)) == at_limit
    # These lengths have equal base64 envelope lengths; decoded length must also be checked.
    with pytest.raises(PdfError, match="pdf_input_budget"):
        decode_pdf_attachment(envelope(at_limit + b" "))
    with pytest.raises(PdfError, match="pdf_input_budget"):
        decode_pdf_attachment({**envelope(), "content_b64": "A" * (MAX_INPUT_BYTES * 2)})


@pytest.mark.parametrize("data", ["/tmp/invoice.pdf", "https://example.invalid/a.pdf", bytearray(PDF_STUB), None])
def test_extractor_requires_bytes_not_paths(data):
    with pytest.raises(PdfError, match="pdf_bytes_required"):
        extract_pdf(data)


@pytest.mark.parametrize("data", [b"", b"hello", b"junk%PDF-1.7"])
def test_pdf_header_is_required(data):
    with pytest.raises(PdfError, match="pdf_bad_header"):
        extract_pdf(data)
