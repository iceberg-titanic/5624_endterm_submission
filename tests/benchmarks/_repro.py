# TUNABLE PARAMETERS
PINNED_CONTACT_DATE = "2026-01-01T00:00:00Z"   # "changed_at" given to address-book entries that carry no date of their own
BLOCK_BEGIN = "<!-- NUMBERS:BEGIN (generated from the results json by benchmarks/report_numbers.py; do not edit by hand) -->"
BLOCK_END = "<!-- NUMBERS:END -->"
TEMP_PLACEHOLDER = "%TEMP%"                    # replaces the machine's temp directory in anything written to a result file
HOME_PLACEHOLDER = "%USERPROFILE%"             # replaces a user profile directory
REPO_PLACEHOLDER = "<repo>"                    # replaces the absolute path of the checkout

"""Shared reproducibility helpers for the benchmark runners (benchmarks/*/run_*.py, benchmarks/traces/*.py).

What each one is for:

  isolate_state(prefix)   every runner keeps signer / session state in a fresh temp folder, whatever the shell's
                          environment says, so a run never reads or writes the developer's wallet folders.
  pin_contact_dates()     agent.wallet_stub dates an address-book entry that has no "changed_at" with the book
                          file's modification time. On a fresh clone that time is "now", so the Stage-6 cooling rule
                          (R12, 24 h) adds a `validation_R12_COOLING_CONTACT` flag for one day and then stops. The
                          runners replace that fallback with PINNED_CONTACT_DATE, so results do not depend on when
                          the repository was cloned. Only the shared fixture book (agent.wallet_stub.ADDRESS_BOOK_PATH)
                          is pinned, and entries that carry a date keep it. src/ is not modified: the function wraps
                          agent.wallet_stub._dates_by_name in this process only.
  scrub(obj)              removes absolute user paths (temp dir, user profile, checkout path) from a result before it
                          is written.
  write_json(path, obj)   scrub + json.dump.
  git_meta()              short and full HEAD, and whether src/ or benchmarks/ differ from HEAD (a result produced on a
                          dirty tree is not the result of that commit).
  add_args / out_dir      the `--out-dir` and `--limit` flags every runner shares.
  summary_lines(...)      the 3-line summary every runner prints.

No network, no model, no third-party import.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "tests" / "benchmarks"

# C:\Users\<name>\AppData\Local\Temp (long or 8.3 short name, either slash), then any other path under a user profile
_WIN_TEMP = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\"'\s]+[\\/]+AppData[\\/]+Local[\\/]+Temp", re.I)
_WIN_HOME = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\"'\s]+", re.I)
_NIX_HOME = re.compile(r"/(?:home|Users)/[^/\"'\s]+")


def isolate_state(prefix: str) -> Path:
    """Point the signer / session root at a fresh temp folder for this process. Returns the folder."""
    folder = Path(tempfile.mkdtemp(prefix=prefix))
    os.environ["ICEBERG_SESSION_ROOT"] = str(folder)
    os.environ.pop("ICEBERG_SESSION_HOME", None)
    return folder


def pin_contact_dates() -> bool:
    """See the module docstring. True when the pin is in place (False, with a warning, if src/ changed shape)."""
    import agent.wallet_stub as ws
    current = getattr(ws, "_dates_by_name", None)
    if current is None:
        print("tests/benchmarks/_repro: agent.wallet_stub._dates_by_name not found; contact dates are NOT pinned "
              "(results may differ for 24 h after a clone)", file=sys.stderr)
        return False
    if getattr(current, "_pinned", False):
        return True

    def dates_by_name(path, book):
        out = current(path, book)
        if Path(path).resolve() != Path(ws.ADDRESS_BOOK_PATH).resolve():
            return out   # only the shared fixture book is pinned: a wallet's own book keeps the real behaviour
        raw = json.loads(ws.at_rest.read_text(path)).get("changed_at")
        raw = raw if isinstance(raw, dict) else {}
        return {name: date if raw.get(name) == date else PINNED_CONTACT_DATE for name, date in out.items()}

    dates_by_name._pinned = True
    ws._dates_by_name = dates_by_name
    return True


def _roots() -> list[tuple[str, str]]:
    """(absolute path text, placeholder), most specific first, in both slash styles."""
    pairs = [(str(ROOT), REPO_PLACEHOLDER), (tempfile.gettempdir(), TEMP_PLACEHOLDER), (str(Path.home()), HOME_PLACEHOLDER)]
    out = []
    for path, name in pairs:
        for form in {path, path.replace("\\", "/"), path.replace("/", "\\")}:
            if len(form) > 3:
                out.append((form, name))
    return sorted(out, key=lambda p: -len(p[0]))


def scrub_text(text: str) -> str:
    for path, name in _roots():
        text = re.sub(re.escape(path), lambda _m, n=name: n, text, flags=re.I)
    text = _WIN_TEMP.sub(lambda _m: TEMP_PLACEHOLDER, text)
    text = _WIN_HOME.sub(lambda _m: HOME_PLACEHOLDER, text)
    return _NIX_HOME.sub(lambda _m: HOME_PLACEHOLDER, text)


def scrub(obj):
    """A copy of a JSON-like object with absolute user paths replaced in every string (keys included)."""
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, dict):
        return {(scrub_text(k) if isinstance(k, str) else k): scrub(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v) for v in obj]
    return obj


def has_user_path(text: str) -> bool:
    return bool(_WIN_HOME.search(text) or _NIX_HOME.search(text))


def write_json(path: Path, obj, *, indent=2) -> None:
    """Write a result file: non-JSON values become strings, then user paths are scrubbed."""
    plain = json.loads(json.dumps(obj, default=str))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(scrub(plain), indent=indent), encoding="utf-8")


def _git(*args: str) -> str | None:
    try:
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).rstrip()
    except Exception:  # noqa: BLE001 - not a git checkout, or git missing
        return None


def git_head() -> str | None:
    return _git("rev-parse", "HEAD")


def git_short() -> str:
    return _git("rev-parse", "--short", "HEAD") or "unknown"


def git_meta() -> dict:
    """What a result needs to say about the checkout it was produced on."""
    dirty = _git("status", "--porcelain", "--", "src", "benchmarks", "fixtures")
    files = sorted(line[3:] for line in (dirty or "").splitlines() if line[3:] and not line.startswith("??"))
    return {"git_head": git_head(), "git_short": git_short(), "git_dirty": bool(files), "git_dirty_files": files[:40]}


def add_args(parser, *, limit: bool = True, limit_help: str = "run only the first N cases of each track (smoke test)"):
    parser.add_argument("--out-dir", type=Path, default=None,
                        help="write the results json and the report here instead of the committed location")
    if limit:
        parser.add_argument("--limit", type=int, default=None, help=limit_help)
    return parser


def out_dir(args, default: Path) -> Path:
    """The folder to write into: --out-dir (created) or the runner's committed location."""
    folder = Path(args.out_dir).resolve() if getattr(args, "out_dir", None) else Path(default)
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def show(path: Path) -> str:
    """A path for printing: repo-relative when inside the checkout, scrubbed otherwise."""
    try:
        return Path(path).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return scrub_text(str(path))


def summary_lines(name: str, wrote, headline: str, harness_errors: int, *, limit=None, elapsed=None, not_applicable=None) -> str:
    """The 3 lines every runner prints last."""
    git = git_meta()
    partial = f" PARTIAL (--limit {limit}): not a result for the record" if limit is not None else ""
    na = "" if not_applicable is None else f" not_applicable_at_head={not_applicable}"
    took = "" if elapsed is None else f" elapsed={elapsed}s"
    return "\n".join([
        f"{name}: wrote {', '.join(show(p) for p in wrote)}{partial}",
        f"{name}: {headline}",
        f"{name}: harness_errors={harness_errors}{na}{took} commit={git['git_short']}{' (dirty tree)' if git['git_dirty'] else ''}",
    ])
