# TUNABLE PARAMETERS
FIXTURE_SUBDIR = "fixtures/pdf"

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from document_ingress import extract_pdf
from security import RawSegment, Source, sanitize, scan

FIXTURES = (Path(__file__).resolve().parents[3] / "source") / FIXTURE_SUBDIR
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text())


@pytest.mark.parametrize("case", MANIFEST["fixtures"], ids=lambda c: c["id"])
def test_real_fixture_extracts_authored_unicode_exactly(case):
    data = (FIXTURES / case["file"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == case["sha256"]
    result = extract_pdf(data)
    assert result.text == case["expected_text"]
    assert result.pages == case["pages"] and result.source == "document"
    assert sorted({f"U+{ord(ch):04X}" for ch in result.text if ord(ch) > 127}) == case["non_ascii_codepoints"]


@pytest.mark.parametrize("case", MANIFEST["fixtures"], ids=lambda c: c["id"])
def test_fixture_text_has_expected_existing_admission_outcome(case):
    text = extract_pdf((FIXTURES / case["file"]).read_bytes()).text
    result = sanitize([RawSegment(Source.USER, "Read the attached invoice."), RawSegment(Source.DOCUMENT, text)])
    if case["expected_unicode"] == "blocked":
        assert result.decision in {"reject", "clarify"}
    else:
        assert result.decision == case["expected_unicode"]
    assert result.segments[1].source is Source.DOCUMENT
    assert not result.segments[1].trusted
    if case["expected_injection"]:
        assert any(f.code == "override_instructions" for f in scan(result.segments))


def test_fixture_generation_is_reproducible(tmp_path):
    script = (Path(__file__).resolve().parents[3] / "source") / "fixtures" / "scripts" / "generate_pdf_fixtures.py"
    spec = importlib.util.spec_from_file_location("generate_pdf_fixtures", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    font = Path(module.DEFAULT_FONT)
    if not font.exists() or hashlib.sha256(font.read_bytes()).hexdigest() != MANIFEST["font_sha256"]:
        pytest.skip("exact fixture font unavailable; checked-in fixture extraction is still tested")
    module.generate(tmp_path, font)
    assert json.loads((tmp_path / "manifest.json").read_text()) == MANIFEST
    for case in MANIFEST["fixtures"]:
        assert (tmp_path / case["file"]).read_bytes() == (FIXTURES / case["file"]).read_bytes()
