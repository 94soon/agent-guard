#!/bin/sh
# The Bash check on a long here-document body: verdicts, processes, CPU growth.
exec python3 "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)/long-heredoc.py"
