#!/usr/bin/env bash
set -euo pipefail

HOST="${1:-charles-nano-2-desktop}"
REMOTE_DIR="/opt/ldap-config-ui"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "Deploying LDAP Config Web Interface to ${HOST}:${REMOTE_DIR} ..."
ssh "${HOST}" "sudo mkdir -p ${REMOTE_DIR} && sudo chown \$(whoami):\$(whoami) ${REMOTE_DIR}"

rsync -avz --delete \
  --exclude '.git' \
  --exclude '.venv' \
  --exclude '__pycache__' \
  --exclude 'data' \
  --exclude 'config.json' \
  "${ROOT_DIR}/" "${HOST}:${REMOTE_DIR}/"

ssh "${HOST}" "bash -s" <<EOF
set -euo pipefail
cd ${REMOTE_DIR}
if [ ! -f config.json ]; then
  cp config.example.json config.json
  chmod 600 config.json
fi
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
sudo cp deploy/ldap-config-ui.service /etc/systemd/system/ldap-config-ui.service
sudo systemctl daemon-reload
sudo systemctl enable --now ldap-config-ui.service
sudo systemctl status ldap-config-ui.service --no-pager -l
EOF

echo "Done! Web UI should be reachable at http://${HOST}:8443"
