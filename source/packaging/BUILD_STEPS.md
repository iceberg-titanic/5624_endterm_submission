# Building the Iceberg single-file binary

The result is one executable: `dist/iceberg-macos-arm64` (Apple Silicon), `dist/iceberg-macos-x86_64` (Intel Mac) or `dist/iceberg-linux-x86_64`. Build on the machine type you want the binary for. The build needs internet and about 5 GB of free disk. The finished binary downloads nothing.

## macOS

1. Install the command line tools (skip if already installed):
   ```bash
   xcode-select --install
   ```
2. Install Rust (skip if `cargo --version` already works):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   source "$HOME/.cargo/env"
   ```
3. Unzip and build (from a git clone, skip the `unzip` and `cd` into the clone instead):
   ```bash
   cd ~/Downloads            # wherever the zip is
   unzip Iceberg2.0-build.zip -d Iceberg2.0
   cd Iceberg2.0
   chmod +x packaging/build_single_binary.sh
   ./packaging/build_single_binary.sh
   ```
   The build takes 10-20 minutes. It finishes with `== built dist/iceberg-macos-arm64 (…)`.
4. Run it:
   ```bash
   ./dist/iceberg-macos-arm64
   ```
   The first launch unpacks the engine (a few seconds) before the window opens.

If you copy the binary to another Mac through a browser, AirDrop or chat, macOS quarantines it. Clear it once on that Mac:
```bash
xattr -d com.apple.quarantine iceberg-macos-arm64
```

## Linux

1. Install `curl`, `gcc` and Rust (step 2 above).
2. Do steps 3 and 4 above. The binary is `dist/iceberg-linux-x86_64`.

## Before running: Ollama

Ollama is not inside the binary. The bundled config (`src/llm/client.py`) expects two local instances: the planner at `http://127.0.0.1:11434` (`PLANNER_HOST`) and the quarantined model at `http://127.0.0.1:11435` (`QLLM_HOST`). The app starts `ollama serve` on either port if nothing answers there, but it does not pull models. Install Ollama from https://ollama.com and run once:
```bash
ollama pull qwen3.5:4b
ollama pull qwen2.5:0.5b
```

## Optional: Prompt Guard

Prompt Guard needs the model files, which are not in this zip. Put the `Llama-Prompt-Guard-2-86M` folder in one of these places:
- `models/Llama-Prompt-Guard-2-86M/` in this folder **before** building (it is then bundled), or
- `~/Library/Application Support/Iceberg/models/Llama-Prompt-Guard-2-86M/` on the Mac (Linux: `~/.local/share/iceberg/models/…`) **after** building.

Without it, the status panel shows Prompt Guard as unavailable and everything else works.

## Where things go

| | macOS | Linux |
| --- | --- | --- |
| Rules, ledger, wallet keystores, run logs | `~/Library/Application Support/Iceberg/` | `~/.local/share/iceberg/` |
| Unpacked engine (safe to delete; re-created) | `~/Library/Caches/Iceberg/` | `~/.cache/iceberg/` |

Gmail: put your `credentials.json` in the first folder.

## If the build fails

- `no 3.12 install_only build for … in release 20251014`: the Python release tag is wrong. Pick a recent tag from https://github.com/astral-sh/python-build-standalone/releases and run `PBS_TAG=<tag> ./packaging/build_single_binary.sh`.
- `missing tool: cargo`: open a new terminal after installing Rust, or run `source "$HOME/.cargo/env"`.
- Anything else: send the last 40 lines of the output.
