"""Read archived campaign data without changing its original byte representation."""
import gzip
import json
from pathlib import Path


def exists(path: Path) -> bool:
    return path.exists() or Path(str(path) + '.gz').exists()


def data_bytes(path: Path) -> bytes:
    if path.exists():
        return path.read_bytes()
    with gzip.open(str(path) + '.gz', 'rb') as stream:
        return stream.read()


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in data_bytes(path).decode('utf-8').splitlines() if line.strip()]
