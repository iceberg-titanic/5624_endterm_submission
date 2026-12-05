# TUNABLE PARAMETERS
MAX_INPUT_BYTES = 64_000
MAX_FILES = 32
PAGE_SEPARATOR = "\n\n"
UNSUPPORTED_ROOT_KEYS = frozenset({"/OpenAction", "/AA", "/AcroForm", "/Collection"})
UNSUPPORTED_NAME_KEYS = frozenset({"/JavaScript", "/EmbeddedFiles"})
UNSUPPORTED_PAGE_KEYS = frozenset({"/AA", "/Annots"})

"""Private worker. Only its validated parent invokes this executable module."""

import io
import json
import sys


_WRITE_FLAGS = 0x1 | 0x2 | 0x100 | 0x200 | 0x400   # O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND (os.open)


def _deny_external(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.startfile", "ctypes."))             or event in ("os.system", "os.posix_spawn"):
        raise RuntimeError("external operations disabled")
    if event == "open" and len(args) >= 3:
        # No file writes (Linux also has RLIMIT_FSIZE 0; Windows has no such limit).
        mode, flags = args[1], args[2]
        if (isinstance(mode, str) and any(c in mode for c in "wax+")) or (isinstance(flags, int) and flags & _WRITE_FLAGS):
            raise RuntimeError("file writes disabled")


def _set_limits(cpu: int, memory: int) -> None:
    if sys.platform == "win32":
        # The parent put this process in a Job Object before sending any bytes (_win_job.py): check, do not trust.
        import os
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        try:
            import _win_job
        finally:
            sys.path.pop(0)
        if not _win_job.limits_in_place(cpu, memory):
            raise OSError("job limits missing")
        return
    import resource
    if sys.platform == "darwin":
        # Accepted but not enforced by macOS; the parent enforces the cap (_mac_watch.py). Best effort here.
        try:
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        except (ValueError, OSError):
            pass
    else:
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (MAX_FILES, MAX_FILES))
    if hasattr(resource, "RLIMIT_NPROC"):
        # Linux: the user's other processes count against this limit, so it cannot be set below the current count without
        # breaking the worker. Keep the account's finite soft limit and make it the hard limit too: the worker cannot raise it.
        soft, _ = resource.getrlimit(resource.RLIMIT_NPROC)
        if soft != resource.RLIM_INFINITY:
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (soft, soft))
            except (ValueError, OSError):
                pass   # best effort: the audit hook still blocks subprocess / exec / spawn


def main() -> dict:
    data = None
    if sys.platform == "win32":
        # The parent writes the PDF only after this process is in its Job Object: reading first means the limits
        # check below cannot run before the job exists. Bytes only; nothing is parsed before the check.
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    try:
        max_pages, max_chars, max_bytes, cpu, memory = map(int, sys.argv[1:6])
        _set_limits(cpu, memory)
    except (ImportError, OSError, ValueError):
        return {"error": "pdf_resource_limits_unavailable"}
    sys.addaudithook(_deny_external)
    if len(sys.argv) > 7 and sys.argv[7]:
        sys.path.append(sys.argv[7])     # Windows: the venv's site-packages (the base interpreter runs this)
    try:
        import pypdf
        if pypdf.__version__ != sys.argv[6]:
            return {"error": "pdf_parser_unavailable"}
    except ImportError:
        return {"error": "pdf_parser_unavailable"}
    try:
        if data is None:
            data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES or not data.startswith(b"%PDF-"):
            return {"error": "pdf_invalid"}
        reader = pypdf.PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted:
            return {"error": "pdf_encrypted"}
        root = reader.root_object
        names = root.get("/Names", {})
        if hasattr(names, "get_object"):
            names = names.get_object()
        if UNSUPPORTED_ROOT_KEYS.intersection(root) or UNSUPPORTED_NAME_KEYS.intersection(names):
            return {"error": "pdf_unsupported_features"}
        if not 1 <= len(reader.pages) <= max_pages:
            return {"error": "pdf_page_budget"}
        parts, chars, size = [], 0, 0
        for page in reader.pages:
            if UNSUPPORTED_PAGE_KEYS.intersection(page):
                return {"error": "pdf_unsupported_features"}
            text = page.extract_text(extraction_mode="plain")
            # No partial admission of mixed scanned/text documents.
            if not text.strip():
                return {"error": "pdf_no_text"}
            separator = PAGE_SEPARATOR if parts else ""
            chars += len(separator) + len(text)
            size += len(separator.encode()) + len(text.encode("utf-8", errors="strict"))
            if chars > max_chars or size > max_bytes:
                return {"error": "pdf_text_budget"}
            parts.append(text)
        return {"text": PAGE_SEPARATOR.join(parts), "pages": len(parts)}
    except Exception:
        # Parser diagnostics can contain attacker-chosen text. Never forward them.
        return {"error": "pdf_invalid"}


if __name__ == "__main__":
    print(json.dumps(main(), ensure_ascii=True, separators=(",", ":")))
