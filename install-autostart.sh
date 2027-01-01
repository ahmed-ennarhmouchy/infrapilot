#!/bin/sh
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$DIR" in
*"
"*|*%*|*'"'*|*"'"*|*'$'*|*'\'*|*'`'*)
  echo "Chemin refuse pour le service systemd : $DIR" >&2
  exit 1
  ;;
esac
mkdir -p ~/.config/systemd/user
[ -L ~/.config/systemd/user/infrapilot.service ] && exit 1
cat > ~/.config/systemd/user/infrapilot.service <<EOF
[Unit]
Description=InfraPilot
After=network.target

[Service]
WorkingDirectory=$DIR
ExecStart="$DIR/run.sh"
Restart=on-failure

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now infrapilot
