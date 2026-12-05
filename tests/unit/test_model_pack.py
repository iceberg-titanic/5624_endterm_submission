# TUNABLE PARAMETERS
PART_BYTES = 4096

"""Small-installer model download (src/llm/model_pack.py): hashes decide, nothing partial is kept, the tar cannot
write outside the models folder. The network is replaced by local bytes."""

import hashlib
import io
import json
import tarfile

import pytest

import app_paths
from llm import model_pack


def _tar(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _install(tmp_path, monkeypatch, pack: bytes, *, part_sha_override=None, whole_sha=None):
    """A fake install root with BUILD_INFO.json naming `pack` split in parts, served from memory."""
    root = tmp_path / "install"
    app = root / "app"
    app.mkdir(parents=True)
    data = tmp_path / "data"
    monkeypatch.setenv(app_paths.ENV_APP_ROOT, str(app))
    monkeypatch.setenv(app_paths.ENV_DATA_DIR, str(data))
    chunks = [pack[i:i + PART_BYTES] for i in range(0, len(pack), PART_BYTES)]
    served = {f"https://example.invalid/pack.{i:03d}": c for i, c in enumerate(chunks)}
    parts = [{"url": u, "sha256": hashlib.sha256(c).hexdigest(), "size": len(c)} for u, c in served.items()]
    if part_sha_override:
        parts[0]["sha256"] = part_sha_override
    info = {"model_pack": {"sha256": whole_sha or hashlib.sha256(pack).hexdigest(), "parts": parts}}
    (root / "BUILD_INFO.json").write_text(json.dumps(info))

    def fetch(url, dest, progress):
        dest.write_bytes(served[url])
        progress(len(served[url]))

    monkeypatch.setattr(model_pack, "_fetch", fetch)
    return data


GOOD = {"ollama/manifests/x": b"m" * 5000, "ollama/blobs/sha256-1": b"b" * 9000,
        "Llama-Prompt-Guard-2-86M/LICENSE": b"licence", "Llama-Prompt-Guard-2-86M/model.safetensors": b"w" * 3000}


def test_download_unpacks_into_the_data_dir(tmp_path, monkeypatch):
    data = _install(tmp_path, monkeypatch, _tar(GOOD))
    assert model_pack.needed()
    events = []
    out = model_pack.download(events.append)
    assert out == data / "models"
    assert (out / "ollama" / "blobs" / "sha256-1").read_bytes() == b"b" * 9000
    assert app_paths.model("ollama") == out / "ollama"            # the app now finds the downloaded copy
    assert not model_pack.needed()
    assert any("Downloading the models" in e["download"] for e in events)
    assert not (data / "downloads" / "model_pack").exists()        # parts removed once unpacked


def test_tampered_part_keeps_nothing(tmp_path, monkeypatch):
    data = _install(tmp_path, monkeypatch, _tar(GOOD), part_sha_override="0" * 64)
    with pytest.raises(model_pack.ModelPackError, match="sha256"):
        model_pack.download()
    assert not (data / "models").exists()


def test_wrong_whole_hash_keeps_nothing(tmp_path, monkeypatch):
    data = _install(tmp_path, monkeypatch, _tar(GOOD), whole_sha="f" * 64)
    with pytest.raises(model_pack.ModelPackError, match="pinned sha256"):
        model_pack.download()
    assert not (data / "models").exists()


def test_tar_cannot_escape_the_models_folder(tmp_path, monkeypatch):
    evil = dict(GOOD)
    evil["../../escaped.txt"] = b"x"
    data = _install(tmp_path, monkeypatch, _tar(evil))
    with pytest.raises(Exception):
        model_pack.download()
    assert not (tmp_path / "escaped.txt").exists() and not (data / "escaped.txt").exists()


def test_checkout_needs_no_download(monkeypatch):
    monkeypatch.delenv(app_paths.ENV_APP_ROOT, raising=False)
    monkeypatch.delenv(app_paths.ENV_DATA_DIR, raising=False)
    assert model_pack.source() is None
    assert not model_pack.needed()


def test_only_https(tmp_path):
    with pytest.raises(model_pack.ModelPackError, match="https"):
        model_pack._fetch("http://example.invalid/x", tmp_path / "x", lambda n: None)


def test_a_private_or_missing_release_is_not_retried(tmp_path, monkeypatch):
    """A 404 (private repo release, or removed) fails at once with what to do instead, not after ATTEMPTS tries."""
    import urllib.error
    calls = []

    def urlopen(req, timeout):
        calls.append(req.full_url)
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    monkeypatch.setenv(app_paths.ENV_DATA_DIR, str(tmp_path / "data"))
    monkeypatch.setattr(model_pack.urllib.request, "urlopen", urlopen)
    with pytest.raises(model_pack.ModelPackError, match="full installer"):
        model_pack._fetch("https://example.invalid/x", tmp_path / "x", lambda n: None)
    assert len(calls) == 1
