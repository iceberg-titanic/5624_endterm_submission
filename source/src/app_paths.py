# TUNABLE PARAMETERS
ENV_APP_ROOT = "ICEBERG_APP_ROOT"   # read-only tree the app ships: src/, fixtures/, wallet/, contracts/, unlinkable_api/
ENV_DATA_DIR = "ICEBERG_DATA_DIR"   # writable per-user tree: runs/, signer_data/, .tokens/, credentials.json
MODELS_DIR = "models"               # under the data dir (small installer, user copy) first, then the app dir (full)
ENV_NODE_BIN = "ICEBERG_NODE_BIN"   # the Node the installed app ships; a checkout uses the one on PATH

"""Where the pipeline reads its shipped files and writes its state.

Two roots, so an installed app never writes into its install folder:

* app root   code and data the app ships (read-only once installed). `ICEBERG_APP_ROOT`, else this checkout.
* data root  everything the app writes (run records, signer data, tokens, logs). `ICEBERG_DATA_DIR`, else the app root.

In a source checkout neither variable is set and both roots are the repository, as before. The installed app's UI
sets both before it starts the engine (src/iceberg_frontend/src/paths.rs). Both are read when a module first asks,
so they must be set before the engine starts, never changed while it runs.
"""

import os
import shutil
from pathlib import Path

_CHECKOUT = Path(__file__).resolve().parent.parent


def _from_env(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        raise RuntimeError(f"{name} must be an absolute path, got {value!r}")
    return path


def app_root() -> Path:
    return _from_env(ENV_APP_ROOT) or _CHECKOUT


def data_root() -> Path:
    return _from_env(ENV_DATA_DIR) or app_root()


def app(*parts: str) -> Path:
    """A shipped file or folder. Never written."""
    return app_root().joinpath(*parts)


def data(*parts: str) -> Path:
    """A file or folder the app writes."""
    return data_root().joinpath(*parts)


def model(*parts: str) -> Path:
    """A local model folder: the user's copy in the data dir wins, else the one the install ships."""
    mine = data(MODELS_DIR, *parts)
    return mine if mine.exists() else app(MODELS_DIR, *parts)


def node_bin() -> str | None:
    """The Node executable for the wallet and Cloud key scripts: the bundled one, else `node` on PATH, else None."""
    path = _from_env(ENV_NODE_BIN)
    if path is not None:
        return str(path) if path.is_file() else None
    return shutil.which("node")


def installed() -> bool:
    """True in an installed app (the data dir is not the app dir)."""
    return data_root() != app_root()
