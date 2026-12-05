#!/usr/bin/env bash
# TUNABLE PARAMETERS
PY_MINOR="3.12"                         # CPython line bundled (pyproject: >=3.12)
PBS_TAG="${PBS_TAG:-20251014}"          # python-build-standalone release (UNVERIFIED tag: check it exists before first use)
PBS_BASE="https://github.com/astral-sh/python-build-standalone/releases/download"
TORCH_CPU_INDEX="https://download.pytorch.org/whl/cpu"   # Linux: CPU-only torch wheels (no CUDA/triton)
DROP_REQS='^(pytest)([^A-Za-z0-9_.-]|$)'       # requirements.txt lines not needed by the native engine
OUT_DIR="${OUT_DIR:-dist}"
STAGE="${STAGE:-target/bundle-stage}"
# Optional: ICEBERG_PY_RUNTIME=<dir> uses an already prepared Python prefix (deps installed) and skips
# the download + pip steps entirely (offline builds, or reusing a previous stage).

# Builds dist/iceberg-<os>-<arch>: one executable holding the UI, the PyO3 engine host, a relocatable CPython,
# all Python dependencies and the pipeline sources. Run from anywhere on Linux or macOS (on a Mac for mac builds;
# cross-building is not supported). Network is used ONLY here, at build time.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
mkdir -p "$STAGE"; STAGE="$(cd "$STAGE" && pwd)"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  TRIPLE=x86_64-unknown-linux-gnu;  OS=linux; ARCH=x86_64 ;;
  Linux-aarch64) TRIPLE=aarch64-unknown-linux-gnu; OS=linux; ARCH=aarch64 ;;
  Darwin-arm64)  TRIPLE=aarch64-apple-darwin;      OS=macos; ARCH=arm64 ;;
  Darwin-x86_64) TRIPLE=x86_64-apple-darwin;       OS=macos; ARCH=x86_64 ;;
  *) echo "unsupported platform $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
for tool in cargo curl; do command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }; done

ROOT="$STAGE/root"          # becomes <cache>/<id>/ on the user's machine
PY="$ROOT/python"
rm -rf "$ROOT"; mkdir -p "$ROOT/bin" "$STAGE/dl" "$OUT_DIR"

# --- 1. Python runtime ---------------------------------------------------------------------------------------
if [[ -n "${ICEBERG_PY_RUNTIME:-}" ]]; then
  echo "== using prepared runtime $ICEBERG_PY_RUNTIME"
  cp -a "$ICEBERG_PY_RUNTIME" "$PY"
else
  sums="$STAGE/dl/SHA256SUMS-$PBS_TAG"
  [[ -s "$sums" ]] || curl -fL --proto '=https' -o "$sums" "$PBS_BASE/$PBS_TAG/SHA256SUMS"
  asset="$(grep -oE "cpython-${PY_MINOR//./\\.}\.[0-9]+\+${PBS_TAG}-${TRIPLE}-install_only\.tar\.gz" "$sums" | head -1)"
  [[ -n "$asset" ]] || { echo "no $PY_MINOR install_only build for $TRIPLE in release $PBS_TAG" >&2; exit 1; }
  tgz="$STAGE/dl/$asset"
  [[ -s "$tgz" ]] || curl -fL --proto '=https' -o "$tgz" "$PBS_BASE/$PBS_TAG/${asset//+/%2B}"
  want="$(grep " $asset\$" "$sums" | cut -d' ' -f1)"
  got="$( (command -v sha256sum >/dev/null && sha256sum "$tgz" || shasum -a 256 "$tgz") | cut -d' ' -f1)"
  [[ "$want" == "$got" ]] || { echo "checksum mismatch for $asset" >&2; rm -f "$tgz"; exit 1; }
  mkdir -p "$STAGE/py-extract"; rm -rf "$STAGE/py-extract/python"
  tar -xzf "$tgz" -C "$STAGE/py-extract"
  mv "$STAGE/py-extract/python" "$PY"

  # --- 2. Python dependencies (into the bundled runtime's own site-packages) ------------------------------------
  PIP=("$PY/bin/python3" -m pip install --no-warn-script-location --disable-pip-version-check)
  if [[ "$OS" == linux ]]; then
    "${PIP[@]}" --index-url "$TORCH_CPU_INDEX" torch   # CPU build; PyPI's default Linux torch pulls CUDA (~5 GB)
  fi
  grep -vE "$DROP_REQS" requirements.txt | sed 's/#.*//' | grep -vE '^[[:space:]]*$' > "$STAGE/requirements.bundle.txt"
  "${PIP[@]}" -r "$STAGE/requirements.bundle.txt"
  "${PIP[@]}" --require-hashes --no-deps -r requirements-unicode.lock
fi
PYBIN="$PY/bin/python3"

# --- 3. Trim what the engine never imports ---------------------------------------------------------------------
STDLIB="$PY/lib/python$PY_MINOR"
rm -rf "$STDLIB/test" "$STDLIB/idlelib" "$STDLIB/turtledemo" "$STDLIB/site-packages/torch/include"
find "$PY" -name __pycache__ -type d -prune -exec rm -rf {} +

# --- 4. Engine host, linked against the bundled libpython via a relative rpath ---------------------------------
export CARGO_TARGET_DIR="$REPO/target/bundle"      # keeps dev/release builds in target/ untouched
if [[ "$OS" == linux ]]; then
  RPATH='-C link-arg=-Wl,-rpath,$ORIGIN/../python/lib'
else
  RPATH='-C link-arg=-Wl,-rpath,@executable_path/../python/lib'
fi
PYO3_PYTHON="$PYBIN" RUSTFLAGS="-L $PY/lib $RPATH" cargo build --release -p iceberg-engine
ENGINE="$ROOT/bin/iceberg-engine"
cp "$CARGO_TARGET_DIR/release/iceberg-engine" "$ENGINE"
if [[ "$OS" == macos ]]; then
  # The loader must find libpython through @rpath, whatever install name the runtime was built with.
  old="$(otool -L "$ENGINE" | awk '/libpython/ {print $1; exit}')"
  [[ -z "$old" || "$old" == @rpath/* ]] || install_name_tool -change "$old" "@rpath/$(basename "$old")" "$ENGINE"
  dylib="$(ls "$PY"/lib/libpython"$PY_MINOR"*.dylib | head -1)"
  install_name_tool -id "@rpath/$(basename "$dylib")" "$dylib"
  codesign -s - -f "$dylib" "$ENGINE"   # arm64 refuses to run modified binaries without a (ad-hoc) signature
else
  strip "$ENGINE"
fi

# --- 5. Pipeline sources and read-only data (working tree, tracked + untracked-not-ignored files) ---------------
EXCLUDE='^(src/iceberg_frontend|src/iceberg_engine_host|src/.*/tests?/|wallet/test/|wallet/node_modules/)'
list_sources() {   # a git checkout honours .gitignore; an unpacked zip has no .git and is copied as is
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files -z --cached --others --exclude-standard -- src fixtures wallet contracts/artifacts
  else
    find src fixtures wallet contracts/artifacts -type f ! -path '*/__pycache__/*' ! -name '*.pyc' -print0
  fi
}
list_sources |
  while IFS= read -r -d '' f; do
    [[ -f "$f" ]] || continue                          # deleted in the working tree
    [[ "$f" =~ $EXCLUDE ]] && continue
    mkdir -p "$ROOT/$(dirname "$f")"; cp -p "$f" "$ROOT/$f"
  done
if [[ -d models ]]; then
  cp -a models "$ROOT/models"                          # shipped: the app then reads it from the payload
else
  echo "!! models/ not found: Prompt Guard will report 'unavailable' unless the user puts the model in the data dir" >&2
fi
git rev-parse --is-inside-work-tree >/dev/null 2>&1 && ! git diff --quiet -- src fixtures wallet contracts/artifacts && echo "!! bundling uncommitted changes from the working tree" >&2

# --- 6. Pack and embed ----------------------------------------------------------------------------------------
PAYLOAD="$STAGE/payload.bin"
ID="$("$PYBIN" -I packaging/pack_payload.py "$ROOT" "$PAYLOAD")"
echo "== payload $(du -h "$PAYLOAD" | cut -f1), id $ID"
ICEBERG_PAYLOAD="$PAYLOAD" ICEBERG_PAYLOAD_ID="$ID" cargo build --release -p iceberg-frontend --features bundle
BIN="$OUT_DIR/iceberg-$OS-$ARCH"
cp "$CARGO_TARGET_DIR/release/iceberg" "$BIN"
if [[ "$OS" == macos ]]; then codesign -s - -f "$BIN"; else strip "$BIN"; fi
echo "== built $BIN ($(du -h "$BIN" | cut -f1))"
