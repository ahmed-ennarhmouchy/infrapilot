#!/bin/sh
set -eu
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT INT TERM
LC_ALL=C awk '
{
  line = $0
  comment = ""
  hash = index(line, "#")
  if (hash) {
    comment = substr(line, hash)
    line = substr(line, 1, hash - 1)
  }
  n = split(line, p, /[[:space:]]+/)
  count = 0
  for (i = 1; i <= n; i++) if (p[i] != "") q[++count] = p[i]
  if (count > 1) {
    keep = ""
    removed = 0
    for (i = 2; i <= count; i++) {
      if (tolower(q[i]) == "infrapilot.local") removed = 1
      else keep = keep " " q[i]
    }
    if (removed) {
      if (keep != "") print q[1] keep (comment != "" ? " " comment : "")
      next
    }
  }
  print $0
}' /etc/hosts > "$tmp"
sudo cp -p /etc/hosts /etc/hosts.infrapilot.bak
sudo tee /etc/hosts < "$tmp" >/dev/null
echo OK
