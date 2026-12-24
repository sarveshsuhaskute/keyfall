#!/bin/sh
# Creates .venv with the first Python that is new enough.
set -e
if [ -x .venv/bin/python ]; then exit 0; fi
for p in python3.12 python3.13 python3.14 python3; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
    echo "Using $("$p" --version)"
    exec "$p" -m venv .venv
  fi
done
echo "KeyFall needs Python 3.12 or newer. Install it from python.org and run this again." >&2
exit 1
