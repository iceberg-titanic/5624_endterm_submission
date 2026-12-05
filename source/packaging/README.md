# Single-file build

```bash
./packaging/build_single_binary.sh          # -> dist/iceberg-<linux|macos>-<arch>
```

Run it on the platform you are building for. Linux x86_64/aarch64 and macOS arm64/x86_64 are supported; cross-building is not. Requirements: `cargo`, `git`, `curl`. On macOS, also the Xcode command line tools (`otool`, `install_name_tool`, `codesign`).

## What is inside

`iceberg` (the iced UI) embeds a gzip payload with:
- the `iceberg-engine` host, linked to `../python/lib/libpython` through a relative rpath;
- a relocatable CPython (python-build-standalone) with CPU-only torch and the other `requirements.txt` packages (minus pytest);
- `src/`, `fixtures/`, `wallet/` and `contracts/artifacts/` from the working tree, including uncommitted changes;
- `models/`, if it exists at build time.

Ollama is not bundled. Install it and pull the models as described in SETUP.md.

## At run time

| What | Linux | macOS | Override |
| --- | --- | --- | --- |
| Unpacked engine (one per build, old builds removed) | `~/.cache/iceberg/<id>/` | `~/Library/Caches/Iceberg/<id>/` | `ICEBERG_CACHE_DIR` |
| State: `runs/`, `signer_data/`, `.tokens/`, `models/`, `credentials.json` | `~/.local/share/iceberg/` | `~/Library/Application Support/Iceberg/` | `ICEBERG_DATA_DIR` |

The first launch of each build unpacks about 1 GB before the window opens. That takes a few seconds and happens once. The state folders inside the unpacked tree are symlinks into the data dir, so upgrades keep your rules, ledger and keystores. A `models/` folder shipped in the payload is used as is, and is not linked.

## Offline / reproducible builds

`ICEBERG_PY_RUNTIME=/path/to/prefix` skips the download and pip steps. It uses a Python prefix that already has every dependency installed, laid out like python-build-standalone's `install_only` tree (`bin/python3`, `lib/libpython3.12.*`).
