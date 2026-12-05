# TUNABLE PARAMETERS
BUILD_INFO = "BUILD_INFO.json"     # at the install root, next to app/ (written by `cargo xtask bundle`)
PACK_KEY = "model_pack"            # its entry: {"sha256": whole pack, "parts": [{"url", "sha256"}...]} (small installer only)
STORE = "ollama"                   # the Ollama store inside the pack (and under app_paths.model())
GUARD = "Llama-Prompt-Guard-2-86M"
CHUNK = 1 << 20
TIMEOUT_S = 60                     # per network read; a stalled transfer is retried, resuming where it stopped
ATTEMPTS = 5                       # tries per part
PROGRESS_EVERY = 0.05              # report every 5% of the pack
NO_ACCESS = (401, 403, 404)        # HTTP codes that mean "not available to this user": not retried

"""Small installer: the models are not shipped, so the first models.start downloads the model pack once, from the
release the installer came from, and unpacks it into the data dir (app_paths.data("models")). Every part and the whole
pack are checked against the sha256 that BUILD_INFO.json pins (written at build time from deps/manifest.toml); a
mismatch keeps nothing. GitHub (the host) sees the user's IP once. The full installer
ships the models and never calls this."""

import hashlib
import json
import os
import shutil
import tarfile
import urllib.request
from collections.abc import Callable
from pathlib import Path

import app_paths


class ModelPackError(RuntimeError):
    pass


def source() -> dict | None:
    """The pack this install expects, from BUILD_INFO.json; None in a checkout or a full install."""
    try:
        info = json.loads((app_paths.app_root().parent / BUILD_INFO).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pack = info.get(PACK_KEY)
    return pack if isinstance(pack, dict) and pack.get("parts") and pack.get("sha256") else None


def needed() -> bool:
    """True when this install has no models yet and knows where to get them."""
    return not app_paths.model(STORE).is_dir() and source() is not None


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(CHUNK):
            h.update(block)
    return h.hexdigest()


def _fetch(url: str, dest: Path, progress: Callable[[int], None]) -> None:
    """Download url to dest, resuming a partial file. Only https."""
    if not url.startswith("https://"):
        raise ModelPackError(f"refusing a non-https model pack URL: {url}")
    last = None
    for _ in range(ATTEMPTS):
        have = dest.stat().st_size if dest.exists() else 0
        req = urllib.request.Request(url, headers={"Range": f"bytes={have}-"} if have else {})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
                if have and r.status != 206:      # the server ignored the range: start over
                    have = 0
                with dest.open("ab" if have else "wb") as f:
                    while block := r.read(CHUNK):
                        f.write(block)
                        progress(len(block))
            return
        except urllib.error.HTTPError as e:
            if e.code == 416:                     # already complete
                return
            if e.code in NO_ACCESS:               # private or removed release: retrying cannot help
                raise ModelPackError(
                    f"the model pack is not downloadable from {url} (HTTP {e.code}; the release is private or gone). "
                    f"Use the full installer, which ships the models, or copy a models folder into "
                    f"{app_paths.data('models')}") from e
            last = e
        except OSError as e:
            last = e
    raise ModelPackError(f"could not download {url}: {last}")


def download(event: Callable[[dict], None] | None = None) -> Path:
    """Download, check and unpack the model pack into the data dir. Returns the models folder."""
    pack = source()
    if pack is None:
        raise ModelPackError("this install has no model pack source")
    parts = pack["parts"]
    total = sum(int(p.get("size", 0)) for p in parts) or None
    work = app_paths.data("downloads", "model_pack")
    work.mkdir(parents=True, exist_ok=True)
    done = 0
    next_report = 0.0

    def progress(n: int) -> None:
        nonlocal done, next_report
        done += n
        if event and total and done / total >= next_report:
            event({"download": f"Downloading the models: {done * 100 // total}% of {total / 1e9:.1f} GB"})
            next_report += PROGRESS_EVERY

    files = []
    for i, part in enumerate(parts):
        f = work / f"part{i:03d}"
        if not (f.exists() and _sha256(f) == part["sha256"]):
            _fetch(part["url"], f, progress)
            got = _sha256(f)
            if got != part["sha256"]:
                f.unlink(missing_ok=True)
                raise ModelPackError(f"model pack part {i + 1} has sha256 {got}, expected {part['sha256']}")
        else:
            progress(f.stat().st_size)
        files.append(f)
    if event:
        event({"download": "Checking the models"})
    whole = hashlib.sha256()
    for f in files:
        with f.open("rb") as fh:
            while block := fh.read(CHUNK):
                whole.update(block)
    if whole.hexdigest() != pack["sha256"]:
        raise ModelPackError("the model pack does not match its pinned sha256; nothing was kept")
    if event:
        event({"download": "Unpacking the models"})
    dest = app_paths.data("models")
    tmp = app_paths.data("models.partial")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    with _Joined(files) as stream, tarfile.open(fileobj=stream, mode="r|") as tar:
        tar.extractall(tmp, filter="data")     # no absolute paths, no "..", no links out of tmp
    dest.mkdir(parents=True, exist_ok=True)
    for name in (STORE, GUARD):
        if not (tmp / name).is_dir():
            raise ModelPackError(f"the model pack has no {name}/")
        shutil.rmtree(dest / name, ignore_errors=True)
        os.replace(tmp / name, dest / name)
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)
    return dest


class _Joined:
    """The parts read back to back as one stream (for tarfile's streaming mode)."""

    def __init__(self, files: list[Path]):
        self._files = list(files)
        self._cur = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self._cur:
            self._cur.close()

    def read(self, n: int = -1) -> bytes:
        out = b""
        while n < 0 or len(out) < n:
            if self._cur is None:
                if not self._files:
                    break
                self._cur = self._files.pop(0).open("rb")
            block = self._cur.read(-1 if n < 0 else n - len(out))
            if not block:
                self._cur.close()
                self._cur = None
                continue
            out += block
        return out
