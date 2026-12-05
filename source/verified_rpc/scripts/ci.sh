#!/usr/bin/env bash
# Runs the Rust and Python suites and prints pass/fail counts.
# Linux or WSL only. Set CARGO_TARGET_DIR to keep build output off a Windows mount.
set -uo pipefail
cd "$(dirname "$0")/.."

rust_log=$(mktemp)
cargo test --locked --offline 2>&1 | tee "$rust_log" | tail -n 5
rust_status=${PIPESTATUS[0]}
rust_line=$(grep -E '^test result:' "$rust_log" | tail -n 1)

py_log=$(mktemp)
python3 -m unittest discover -s scripts -p 'test_*.py' 2>&1 | tee "$py_log" | tail -n 8
py_status=${PIPESTATUS[0]}
py_line=$(grep -E '^Ran ' "$py_log" | tail -n 1)

echo
echo "== summary =="
echo "commit:  $(git rev-parse --short HEAD)$(git diff --quiet || echo '+dirty')"
echo "rust:    ${rust_line:-no result} (exit $rust_status)"
echo "python:  ${py_line:-no result} (exit $py_status)"
rm -f "$rust_log" "$py_log"
exit $(( rust_status != 0 || py_status != 0 ))
