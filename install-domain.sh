#!/bin/sh
set -eu
if awk '{ line = $0; sub(/#.*/, "", line); n = split(line, p, /[[:space:]]+/); for (i = 2; i <= n; i++) if (tolower(p[i]) == "infrapilot.local") found = 1 } END { exit !found }' /etc/hosts; then
  :
else
  echo "127.0.0.1 infrapilot.local" | sudo tee -a /etc/hosts >/dev/null
fi
echo http://infrapilot.local:8765
