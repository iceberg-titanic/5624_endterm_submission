# TUNABLE PARAMETERS
PARSER_VERSION = "7.1.1"
MAX_INPUT_BYTES = 64_000
MAX_PAGES = 8
MAX_TEXT_CHARS = 8_000
MAX_TEXT_BYTES = 32_000
WALL_SECONDS = 5.0
CPU_SECONDS = 3
MEMORY_BYTES = 256 * 1024 * 1024
MAX_WORKER_OUTPUT_BYTES = 100_000
SUPPORTED_PLATFORMS = ("linux", "win32", "darwin")   # linux: setrlimit in the worker; win32: a Job Object (_win_job.py); darwin: setrlimit + a memory watch (_mac_watch.py)
PAGE_SEPARATOR = "\n\n"

"""Bounded PDF text extraction; accepted text still requires the security pipeline.

This module accepts app-read bytes only. It gives no file or tool access to a model.
The separate worker enforces resource limits before importing the PDF parser (Linux: setrlimit). On Windows the
parent puts the worker in a Job Object before sending it any bytes, and the worker checks that job's limits.
"""

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import sys


class PdfError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class PdfExtraction:
    text: str
    pages: int
    sha256: str
    parser_version: str = PARSER_VERSION
    source: str = "document"


def decode_pdf_attachment(segment: Mapping) -> bytes:
    """Validate the reserved PDF attachment envelope without opening anything."""
    if not isinstance(segment, Mapping) or set(segment) != {"source", "format", "content_b64"}:
        raise PdfError("pdf_bad_envelope")
    if segment["source"] != "document" or segment["format"] != "pdf":
        raise PdfError("pdf_bad_envelope")
    encoded = segment["content_b64"]
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_INPUT_BYTES + 2) // 3):
        raise PdfError("pdf_input_budget")
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise PdfError("pdf_bad_base64") from None
    _validate_bytes(data)
    return data


def _validate_bytes(data: bytes) -> None:
    if type(data) is not bytes:
        raise PdfError("pdf_bytes_required")
    if len(data) > MAX_INPUT_BYTES:
        raise PdfError("pdf_input_budget")
    if not data.startswith(b"%PDF-"):
        raise PdfError("pdf_bad_header")


def _windows_command(command: list[str]) -> list[str]:
    """A venv's python.exe is only a launcher: it starts the base interpreter as a child, which the job would either
    miss (started before the job is assigned) or forbid (one active process). So run the base interpreter itself
    (the `home` in the venv's pyvenv.cfg) and give the worker the folder pypdf is installed in (found without
    importing it here)."""
    import importlib.util
    import os
    python = Path(command[0])
    if not python.is_file() and (python.parent.parent / "Scripts" / "python.exe").is_file():
        python = python.parent.parent / "Scripts" / "python.exe"    # an engine host built before it knew Windows
    command = [str(_base_python(python)), *command[1:]]
    spec = importlib.util.find_spec("pypdf")
    site = os.path.dirname(os.path.dirname(spec.origin)) if spec and spec.origin else ""
    return [*command, site]


def _base_python(python: Path) -> Path:
    for cfg in (python.parent / "pyvenv.cfg", python.parent.parent / "pyvenv.cfg"):
        try:
            lines = cfg.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            key, _, value = line.partition("=")
            if key.strip().lower() == "home" and (Path(value.strip()) / "python.exe").is_file():
                return Path(value.strip()) / "python.exe"
    return python


def _interpreter() -> str:
    """A Python CLI to run the worker with. sys.executable is one in a plain Python process; the app's engine host
    embeds Python, so there it is the host's own exe (running it as the worker fails: pdf_worker_failed). The host
    sets sys._iceberg_worker_python when it knows the venv; otherwise use the interpreter the host is linked
    against (its base_prefix), and _windows_command / the worker find pypdf through this process's import path."""
    exe = Path(sys.executable)
    if exe.name.lower().startswith("python"):
        return sys.executable
    base = Path(sys.base_prefix)
    for candidate in (base / "python.exe", base / "bin" / "python3"):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def extract_pdf(data: bytes) -> PdfExtraction:
    _validate_bytes(data)
    if sys.platform not in SUPPORTED_PLATFORMS:
        raise PdfError("pdf_resource_limits_unavailable")
    worker = Path(__file__).with_name("_pdf_worker.py")
    python = getattr(sys, "_iceberg_worker_python", None) or _interpreter()
    if not python:
        raise PdfError("pdf_worker_unavailable")
    command = [python, "-I", "-B", str(worker), str(MAX_PAGES), str(MAX_TEXT_CHARS),
               str(MAX_TEXT_BYTES), str(CPU_SECONDS), str(MEMORY_BYTES), PARSER_VERSION]
    if sys.platform == "win32":
        command = _windows_command(command)
    # No inherited API keys, Python startup hooks, or model configuration in the worker. Windows Python needs
    # SYSTEMROOT to start (its random seed and DLL lookups), and nothing else.
    env = {"LANG": "C.UTF-8"}
    extra = {}
    if sys.platform == "win32":
        import os
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
        extra["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, env=env, close_fds=True, **extra)
    except OSError:
        raise PdfError("pdf_worker_unavailable") from None
    job = None
    watch = None
    if sys.platform == "darwin":
        # macOS ignores RLIMIT_AS: the memory cap is enforced from here. Started before any PDF byte is written.
        from . import _mac_watch
        try:
            watch = _mac_watch.watch(process, MEMORY_BYTES)
        except (OSError, AttributeError):
            process.kill()
            process.communicate()
            raise PdfError("pdf_resource_limits_unavailable") from None
    if sys.platform == "win32":
        # Before any PDF byte is written: untrusted input is only ever parsed inside the job.
        from . import _win_job
        try:
            job = _win_job.confine(int(process._handle), CPU_SECONDS, MEMORY_BYTES)
        except (OSError, AttributeError):
            process.kill()
            process.communicate()
            raise PdfError("pdf_resource_limits_unavailable") from None
    try:
        output, _ = process.communicate(data, timeout=WALL_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise PdfError("pdf_timeout") from None
    except BaseException:
        process.kill()
        process.communicate()
        raise
    finally:
        if job is not None:
            _win_job.close(job)
        if watch is not None:
            watch.set()
    if process.returncode != 0 or len(output) > MAX_WORKER_OUTPUT_BYTES:
        raise PdfError("pdf_worker_failed")
    try:
        reply = json.loads(output)
    except (ValueError, UnicodeError):
        raise PdfError("pdf_worker_failed") from None
    if not isinstance(reply, dict):
        raise PdfError("pdf_worker_failed")
    if set(reply) == {"error"}:
        allowed = {"pdf_invalid", "pdf_encrypted", "pdf_page_budget", "pdf_text_budget", "pdf_no_text",
                   "pdf_unsupported_features", "pdf_parser_unavailable", "pdf_resource_limits_unavailable"}
        raise PdfError(reply["error"] if isinstance(reply["error"], str) and reply["error"] in allowed
                       else "pdf_worker_failed")
    if set(reply) != {"text", "pages"}:
        raise PdfError("pdf_worker_failed")
    text, pages = reply["text"], reply["pages"]
    if (not isinstance(text, str) or type(pages) is not int or not 1 <= pages <= MAX_PAGES):
        raise PdfError("pdf_worker_failed")
    try:
        size = len(text.encode("utf-8", errors="strict"))
    except UnicodeError:
        raise PdfError("pdf_invalid") from None
    if len(text) > MAX_TEXT_CHARS or size > MAX_TEXT_BYTES:
        raise PdfError("pdf_text_budget")
    if not text.strip():
        raise PdfError("pdf_no_text")
    return PdfExtraction(text, pages, hashlib.sha256(data).hexdigest())
