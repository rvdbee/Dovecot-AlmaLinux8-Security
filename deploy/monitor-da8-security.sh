#!/bin/bash
# monitor-da8-security.sh — Lokale bewaking (bijv. dagelijks via cron): waarschuwt als de gepatchte build is overschreven of DirectAdmin een nieuwe versie aanbiedt. Alleen lezen.
# Zie deploy/LEESMIJ.md en docs/productie-gereedheid.md. MIT-licentie.
set -euo pipefail
DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
PY=/usr/libexec/platform-python
if [ ! -x "$PY" ]; then PY="$(command -v python3 || true)"; fi
if [ -z "$PY" ]; then echo "Python 3 (platform-python) niet gevonden" >&2; exit 5; fi
# -I: geïsoleerd (geen omgevingsvariabelen of site-packages), -B: geen .pyc schrijven.
exec "$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from da8 import cli; sys.exit(cli.main(sys.argv[2:]))' "$DIR" monitor "$@"
