# TUNABLE PARAMETERS
MAGIC = b"ICEBERG-PAYLOAD-1\n"   # must match MAGIC in src/iceberg_frontend/src/bundle.rs
GZIP_LEVEL = 9                   # one-time cost at build; smaller binary
ID_LEN = 16                      # hex chars of the payload sha256 used as the unpack folder name
SKIP_NAMES = {"__pycache__", ".DS_Store"}

"""Pack a staged directory into the single-file payload that bundle.rs unpacks.

    python pack_payload.py <staged root> <out file>      -> prints the payload id

Stdlib only. Records are sorted so the same tree gives the same bytes (and id). Symlinks are stored as links,
never followed; absolute targets are rejected (the reader would reject them too).
"""

import gzip
import hashlib
import os
import stat
import struct
import sys
from pathlib import Path


def records(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_NAMES)
        base = Path(dirpath)
        for name in dirnames + sorted(f for f in filenames if f not in SKIP_NAMES and not f.endswith(".pyc")):
            yield base / name


def pack(root: Path, out: Path) -> str:
    with open(out, "wb") as raw:
        raw.write(MAGIC)
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=GZIP_LEVEL, mtime=0) as gz:
            for path in records(root):
                rel = path.relative_to(root).as_posix().encode()
                st = path.lstat()
                if stat.S_ISLNK(st.st_mode):
                    target = os.readlink(path)
                    if os.path.isabs(target):
                        raise SystemExit(f"absolute symlink not allowed in payload: {path} -> {target}")
                    data = target.encode()
                    gz.write(struct.pack("<BI", 3, len(rel)) + rel + struct.pack("<IQ", 0, len(data)) + data)
                elif stat.S_ISDIR(st.st_mode):
                    gz.write(struct.pack("<BI", 1, len(rel)) + rel + struct.pack("<IQ", 0o755, 0))
                elif stat.S_ISREG(st.st_mode):
                    gz.write(struct.pack("<BI", 2, len(rel)) + rel + struct.pack("<IQ", st.st_mode & 0o777, st.st_size))
                    with open(path, "rb") as f:
                        while chunk := f.read(1 << 20):
                            gz.write(chunk)
                # sockets, fifos, devices: not part of a payload; skipped
            gz.write(b"\x00")
    h = hashlib.sha256()
    with open(out, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()[:ID_LEN]


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    print(pack(Path(sys.argv[1]), Path(sys.argv[2])))
