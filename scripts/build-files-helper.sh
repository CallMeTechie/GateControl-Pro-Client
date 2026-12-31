#!/usr/bin/env bash
# gc-files-helper.exe (files-helper/): Dateien lesen und speichern mit den Rechten der angemeldeten Person.
# Mit fester C-Laufzeit: Der Starter sucht Bibliotheken nur im Systemordner (files-helper/build.rs), dort fehlt
# vcruntime140.dll auf manchen PCs.
#   scripts/build-files-helper.sh [weitere Argumente für cargo build]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../files-helper"
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" cargo build --release --locked "$@"
EXE=target/release/gc-files-helper.exe
if [ -f "$EXE" ]; then "$EXE" --version; fi
