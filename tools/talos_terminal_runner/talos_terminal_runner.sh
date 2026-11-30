#!/bin/sh
# Convenience entrypoint; never signs or authorizes RUN.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$HERE/talos_terminal_runner.py" "$@"
