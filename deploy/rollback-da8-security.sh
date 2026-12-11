#!/bin/bash
# rollback-da8-security.sh — Zet de toestand van vóór de installatie terug uit de gecontroleerde back-up. Standaard dry-run; uitvoeren met --apply.
# Zie deploy/LEESMIJ.md en docs/productie-gereedheid.md. MIT-licentie.
set -euo pipefail
DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
PY=/usr/libexec/platform-python
if [ ! -x "$PY" ]; then PY="$(command -v python3 || true)"; fi
if [ -z "$PY" ]; then echo "Python 3 (platform-python) niet gevonden" >&2; exit 5; fi
# -I: geïsoleerd (geen omgevingsvariabelen of site-packages), -B: geen .pyc schrijven.
exec "$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from da8 import cli; sys.exit(cli.main(sys.argv[2:]))' "$DIR" rollback "$@"
