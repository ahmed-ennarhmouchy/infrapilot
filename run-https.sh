#!/bin/sh
cd -- "$(dirname -- "$0")"
PYTHONPATH=src python3 -m infrapilot serve --host 0.0.0.0 --tls-cert data/cert.pem --tls-key data/key.pem
