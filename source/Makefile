.PHONY: engine-dev native engine-module test-compile strip clean check rpc-handler-build rpc-handler-run tor-run

BUILD_DIR := build
# Must be the same interpreter PyO3 links against (PYO3_PYTHON); the compiled module is ABI-specific.
PYTHON ?= python3
RPC_HANDLER_PROFILE ?= config.iceberg.sepolia.toml
# Interpreter the dev engine host embeds: the .venv's (the host adds its site-packages at start).
VENV_PYTHON ?= $(CURDIR)/.venv/bin/python
PY_LIBDIR = $(shell $(VENV_PYTHON) -c "import sysconfig; print(sysconfig.get_config_var('LIBDIR'))")
PY_SONAME = $(shell $(VENV_PYTHON) -c "import sysconfig; print(sysconfig.get_config_var('INSTSONAME'))")
PY_LDLIB = $(shell $(VENV_PYTHON) -c "import sysconfig; print(sysconfig.get_config_var('LDLIBRARY'))")
ENGINE_PKG := src/iceberg_engine
ENGINE_INCLUDES := 		--include-package=iceberg_engine 		--include-package=agent 		--include-package=security 		--include-package=bridge 		--include-package=signing 		--include-package=core 		--include-package=executor 		--include-package=llm 		--include-package=verify 		--include-package=access_layer 		--include-package=integrations 		--include-package=approval

# =============================================================================
# Native UI + engine host (iced frontend, PyO3 host). No sockets: the UI spawns the host on stdio pipes.
# =============================================================================
# Debug UI + engine host linked against the .venv's Python, so the engine sees the packages installed there.
# Distros that ship only libpythonX.Y.so.1.0 (no -devel package) get a link-time symlink under target/.
engine-dev:
	mkdir -p target/pylink
	ln -sf $(PY_LIBDIR)/$(PY_SONAME) target/pylink/$(PY_LDLIB)
	PYO3_PYTHON=$(VENV_PYTHON) RUSTFLAGS="-L $(CURDIR)/target/pylink" cargo build -p iceberg-engine
	cargo build -p iceberg-frontend

native:
	PYO3_PYTHON=$(PYTHON) cargo build --release
	@echo "=== target/release/iceberg + target/release/iceberg-engine ==="

# =============================================================================
# Compiled engine module (.so/.pyd) placed next to the host executable.
# UNVERIFIED: several packages resolve runs/, signer_data/, models/, fixtures/ and wallet/ relative to
# __file__, which points inside the build output once compiled. Fix those paths before shipping this.
# =============================================================================
engine-module:
	@mkdir -p $(BUILD_DIR)
	PYTHONPATH=src/:. $(PYTHON) -m nuitka 		--module $(ENGINE_PKG) 		$(ENGINE_INCLUDES) 		--output-dir=$(BUILD_DIR) 		--remove-output
	@echo "=== Copy $(BUILD_DIR)/iceberg_engine.* next to target/release/iceberg-engine ==="

# =============================================================================
# Quick test compile: excludes heavy ML modules (Prompt Guard then reports "unavailable")
# =============================================================================
test-compile:
	@mkdir -p $(BUILD_DIR)/test
	PYTHONPATH=src/:. $(PYTHON) -m nuitka 		--module $(ENGINE_PKG) 		$(ENGINE_INCLUDES) 		--nofollow-import-to=torch 		--nofollow-import-to=transformers 		--output-dir=$(BUILD_DIR)/test 		--remove-output

# =============================================================================
# Strip debug symbols from production binary
# =============================================================================
strip:
	strip target/release/iceberg target/release/iceberg-engine

# =============================================================================
# Remove all build artifacts
# =============================================================================
clean:
	rm -rf $(BUILD_DIR)

# =============================================================================
# Pre-flight checks
# =============================================================================
check:
	@echo "=== Pre-flight checks ==="
	@$(PYTHON) -c "import langgraph; print('langgraph OK')"
	@$(PYTHON) -c "import pydantic; print('pydantic OK')"
	@$(PYTHON) -c "import ollama; print('ollama OK')"
	@$(PYTHON) -c "import glyphguard; print('glyphguard OK')"
	@$(PYTHON) -c "import cedarpy; print('cedarpy OK')"
	@$(PYTHON) -c "import torch; print('torch OK')"
	@$(PYTHON) -c "import transformers; print('transformers OK')"
	@$(PYTHON) -m nuitka --version >/dev/null 2>&1 && echo "Nuitka OK" || (echo "Nuitka NOT FOUND" && exit 1)
	@echo "=== All checks passed ==="
# Build and start the optional local RPC process from its own workspace.
rpc-handler-build:
	cd rpc-handler && cargo build --release --locked

rpc-handler-run:
	cd rpc-handler && cargo run --release --locked -- --config-path "$(RPC_HANDLER_PROFILE)"

# The Tor client the RPC Handler's profile expects (packaging/tor/README.md). Start it first and keep its data.
tor-run:
	mkdir -p -m 700 rpc-handler/.state/tor
	tor -f packaging/tor/torrc --DataDirectory "$(CURDIR)/rpc-handler/.state/tor"
